#!/usr/bin/env python3
"""k8s_triage.py — offline parser + rule engine for pasted kubectl text output.

READ-ONLY by design: never contacts a cluster, never shells out to kubectl,
needs no kubeconfig, performs no writes. Input is text you pasted or saved
from your own terminal (see SKILL.md for the collection checklist).

Usage:
    k8s_triage.py --file out.txt              # parse only -> structured JSON
    cat out.txt | k8s_triage.py               # same, via stdin
    k8s_triage.py --file out.txt --diagnose   # parse + rules -> findings JSON
    k8s_triage.py --rules custom.yaml --diagnose

Output is always JSON on stdout. Exit code 0 on success; 2 on unreadable input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DEFAULT_RULES = Path(__file__).resolve().parents[1] / "knowledge" / "rules.yaml"

# ---------------------------------------------------------------- segmentation

# A table segment starts at a header line like:
#   NAME   READY   STATUS   RESTARTS   AGE          (kubectl get pods ...)
#   LAST SEEN   TYPE   REASON   OBJECT   MESSAGE    (kubectl get events)
TABLE_START = re.compile(r"^(NAME|LAST SEEN|TIMESTAMP)\s{2,}\S|^AGE\s{2,}TYPE\b")
DESCRIBE_START = re.compile(r"^Name:\s+\S")
KV = re.compile(r"^(\S[^:]*?):\s*(.*)$")


def split_segments(text: str) -> list[tuple[str, list[str]]]:
    """Split mixed kubectl output into ('table'|'describe', lines) segments."""
    segments: list[tuple[str, list[str]]] = []
    kind: str | None = None
    buf: list[str] = []

    def flush() -> None:
        nonlocal buf
        if kind is not None and buf:
            segments.append((kind, buf))
        buf = []

    for line in text.splitlines():
        if TABLE_START.match(line):
            flush()
            kind = "table"
            buf = [line]
        elif DESCRIBE_START.match(line):
            flush()
            kind = "describe"
            buf = [line]
        elif kind is None:
            continue  # preamble noise before the first recognizable section
        else:
            buf.append(line)
    flush()
    return segments


# ---------------------------------------------------------------- table parsing

def parse_table(lines: list[str]) -> dict:
    """Parse a kubectl column table BY HEADER COLUMN NAMES, not positions.

    Returns {"header": [...], "rows": [{col: value}], "raw": [...]}.
    Wrapped continuation lines (MESSAGE text spilling to the next line) are
    appended to the previous row's last column.
    """
    header_line = lines[0]
    cols: list[tuple[str, int]] = [(m.group(0), m.start())
                                   for m in re.finditer(r"\S+", header_line)]
    # merge multi-word header cells ("LAST SEEN") into one column
    merged: list[tuple[str, int]] = []
    i = 0
    while i < len(cols):
        name, start = cols[i]
        if name.upper() == "LAST" and i + 1 < len(cols) and cols[i + 1][0].upper() == "SEEN":
            merged.append(("LAST SEEN", start))
            i += 2
        else:
            merged.append((name, start))
            i += 1
    names = [c[0] for c in merged]

    rows: list[dict] = []
    raw: list[str] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        raw.append(line)
        row: dict = {}
        for idx, (name, start) in enumerate(merged):
            end = merged[idx + 1][1] if idx + 1 < len(merged) else len(line)
            row[name] = line[start:end].strip() if len(line) > start else ""
        # continuation line: first column empty but the line has content
        if row.get(names[0], "") == "" and line.strip() and rows:
            last = names[-1]
            rows[-1][last] = (rows[-1].get(last, "") + " " + line.strip()).strip()
            continue
        rows.append(row)
    return {"header": names, "rows": rows, "raw": raw}


def classify_table(parsed: dict) -> str:
    h = set(x.upper() for x in parsed["header"])
    if {"TYPE", "REASON"} <= h:
        return "events"
    if "STATUS" in h and ("READY" in h or ("IP" in h and "NODE" in h)):
        return "pods"
    if "ENDPOINTS" in h or ("ADDRESS" in h and "PORTS" in h):
        return "endpoints"
    if "VOLUME" in h and "CAPACITY" in h:
        return "pvcs"
    return "generic"


def _raw_for(parsed: dict, row: dict) -> str:
    name = row.get("NAME", "")
    for line in parsed["raw"]:
        if name and line.split() and line.split()[0] == name:
            return line
    return ""


# ---------------------------------------------------------------- describe parsing

def parse_describe(lines: list[str]) -> dict:
    """Parse `kubectl describe` output into a nested dict + engine summaries.

    Top-level `Key: value` lines open sections; indented lines nest under them.
    A key that ends up holding only an inline value is collapsed back to a
    scalar; keys with an inline value AND children keep it under "$".
    """
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    name = ""
    events_raw: list[str] = []
    in_events = False

    for line in lines:
        if not line.strip():
            in_events = False
            continue
        if in_events:  # event lines under the Events: header may contain colons
            events_raw.append(line)
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        m = KV.match(stripped)
        if not m:
            continue
        key, val = m.group(1).strip(), m.group(2).strip()
        if indent == 0:
            in_events = key.lower() == "events"
            if key == "Name" and val:
                name = val
            container: dict = {"$": val} if val else {}
            root[key] = container
            stack = [(-1, root), (0, container)]
            continue
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if key in parent:
            container = parent[key]
            if isinstance(container, str):
                container = {"$": container}
                parent[key] = container
            if val and "$" not in container:
                container["$"] = val
        else:
            container = {"$": val} if val else {}
            parent[key] = container
        stack.append((indent, container))

    _collapse(root)
    summaries = extract_describe_summaries(root)
    return {"name": name, "tree": root, "events_raw": events_raw, **summaries}


def _collapse(node) -> None:
    """Replace {'$': 'x'}-only dicts with the scalar 'x' (recursively)."""
    if isinstance(node, dict):
        for k, v in list(node.items()):
            _collapse(v)
            if isinstance(v, dict) and set(v) == {"$"}:
                node[k] = v["$"]


def _state_info(block) -> dict:
    if not isinstance(block, dict):
        return {}
    out: dict = {"state": block.get("$", "")}
    for src, dst in (("Reason", "reason"), ("Exit Code", "exit_code"),
                     ("Message", "message"), ("Started At", "started_at"),
                     ("Finished At", "finished_at")):
        if isinstance(block.get(src), str):
            out[dst] = block[src]
    return out


def extract_describe_summaries(root: dict) -> dict:
    """Pull container states / conditions out of a describe tree for rules."""
    out: dict = {"containers": [], "conditions": root.get("Conditions")}
    if not isinstance(out["conditions"], dict):
        out["conditions"] = None

    def walk(node) -> None:
        if not isinstance(node, dict):
            return
        if isinstance(node.get("State"), dict):
            c: dict = {"current": _state_info(node["State"])}
            if isinstance(node.get("Last State"), dict):
                c["last"] = _state_info(node["Last State"])
            out["containers"].append(c)
        for k, v in node.items():
            if k != "$":
                walk(v)
    walk(root)
    return out


def _tree_lines(node, out=None) -> list[str]:
    if out is None:
        out = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$":
                if v:
                    out.append(str(v))
            elif isinstance(v, dict):
                out.append(f"{k}:")
                _tree_lines(v, out)
            elif isinstance(v, list):
                out.append(f"{k}:")
                for item in v:
                    _tree_lines(item, out)
            else:
                out.append(f"{k}: {v}")
    elif isinstance(node, list):
        for item in node:
            _tree_lines(item, out)
    return out


# ---------------------------------------------------------------- corpus assembly

def build_corpus(segments: list[tuple[str, list[str]]]) -> dict:
    corpus: dict = {"pods": [], "events": [], "endpoints": [], "pvcs": [],
                    "describes": [], "other_tables": [], "warnings": []}
    for kind, lines in segments:
        if kind == "describe":
            d = parse_describe(lines)
            corpus["describes"].append(d)
            for raw in d["events_raw"]:
                corpus["events"].append({"source": "describe", "raw": raw,
                                          "type": "", "reason": "",
                                          "message": raw.strip()})
            continue
        parsed = parse_table(lines)
        t = classify_table(parsed)
        if t == "pods":
            for row in parsed["rows"]:
                corpus["pods"].append({**row, "raw": _raw_for(parsed, row)})
        elif t == "events":
            for row in parsed["rows"]:
                corpus["events"].append({"source": "get", "raw": _raw_for(parsed, row),
                                          "type": row.get("TYPE", ""),
                                          "reason": row.get("REASON", ""),
                                          "message": row.get("MESSAGE", "")})
        elif t == "endpoints":
            corpus["endpoints"].append({"rows": parsed["rows"], "raw": parsed["raw"]})
        elif t == "pvcs":
            for row in parsed["rows"]:
                corpus["pvcs"].append({**row, "raw": _raw_for(parsed, row)})
        else:
            corpus["other_tables"].append({"type": t, "header": parsed["header"],
                                           "rows": parsed["rows"]})
    return corpus


# ---------------------------------------------------------------- missing-input hints

def missing_hints(corpus: dict) -> list[str]:
    hints: list[str] = []
    bad = [p for p in corpus["pods"]
           if p.get("STATUS") not in ("Running", "Completed", "Succeeded")]
    if bad and not corpus["describes"]:
        names = ", ".join(sorted({p.get("NAME", "?") for p in bad})[:3])
        hints.append(f"pods {names} are not Running but no describe output was provided; "
                     f"please also feed: kubectl describe pod <pod> -n <ns>")
    if not corpus["events"]:
        hints.append("no events section found; please also feed: "
                     "kubectl get events -n <ns> --sort-by=.lastTimestamp | tail -50")
    if not corpus["endpoints"]:
        hints.append("no `kubectl get endpoints` table found; if diagnosing service "
                     "reachability, please also feed: kubectl get endpoints <svc> -n <ns>")
    return hints


# ---------------------------------------------------------------- rule engine

def load_rules(path: Path) -> dict:
    try:
        import yaml  # noqa: PLC0415
    except ImportError:
        raise SystemExit("pyyaml is required for --diagnose (pip install pyyaml)")
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _event_matches(pred: dict, ev: dict) -> bool:
    if pred.get("reason") and ev.get("reason", "").lower() != pred["reason"].lower():
        return False
    msg = (ev.get("message", "") + " " + ev.get("raw", "")).lower()
    contains = pred.get("contains") or []
    if isinstance(contains, str):
        contains = [contains]
    if contains and not any(c.lower() in msg for c in contains):
        return False
    regex = pred.get("regex")
    if regex and not re.search(regex, msg, re.IGNORECASE):
        return False
    return True


def _pod_matches(pred: dict, pod: dict) -> bool:
    status = pred.get("status")
    if status:
        actual = pod.get("STATUS", "").lower()
        if not (actual == status.lower() or actual.startswith(status.lower())):
            return False
    name_contains = pred.get("name_contains")
    if name_contains and name_contains.lower() not in pod.get("NAME", "").lower():
        return False
    restarts_gte = pred.get("restarts_gte")
    if restarts_gte is not None:
        try:
            if int(pod.get("RESTARTS", "0") or 0) < int(restarts_gte):
                return False
        except ValueError:
            return False
    return True


def _describe_matches(pred: dict, d: dict) -> list[str] | None:
    """Return evidence lines if this describe matches the predicate, else None."""
    name_contains = pred.get("name_contains")
    if name_contains and name_contains.lower() not in d.get("name", "").lower():
        return None
    text = "\n".join(_tree_lines(d["tree"])).lower()
    all_list = pred.get("contains_all") or []
    if isinstance(all_list, str):
        all_list = [all_list]
    for c in all_list:
        if c.lower() not in text:
            return None
    any_list = pred.get("contains_any") or []
    if isinstance(any_list, str):
        any_list = [any_list]
    if any_list and not any(c.lower() in text for c in any_list):
        return None
    exit_code = pred.get("exit_code")
    last_reason = pred.get("last_state_reason")
    state_reason = pred.get("state_reason")
    if exit_code is not None or last_reason or state_reason:
        hit = False
        for c in d.get("containers", []):
            for side in ("current", "last"):
                info = c.get(side) or {}
                if exit_code is not None and str(info.get("exit_code", "")) != str(exit_code):
                    continue
                if last_reason and (side != "last"
                                    or str(info.get("reason", "")).lower() != last_reason.lower()):
                    continue
                if state_reason and (side != "current"
                                     or str(info.get("reason", "")).lower() != state_reason.lower()):
                    continue
                hit = True
        if not hit:
            return None
    evidence: list[str] = []
    for kw in all_list + any_list:
        for line in _tree_lines(d["tree"]):
            if kw.lower() in line.lower():
                evidence.append(line.strip())
                break
    if not evidence:
        evidence.append(f"describe {d.get('name', '?')}: matched rule predicates")
    return evidence


def diagnose(corpus: dict, rules_doc: dict) -> dict:
    scenarios = rules_doc.get("scenarios", {})
    findings: list[dict] = []
    seen: set[str] = set()
    evaluated = 0
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    for scenario, spec in scenarios.items():
        for rule in (spec or {}).get("rules", []):
            evaluated += 1
            evidences: list[str] = []
            fired = True
            for pred in rule.get("when", []):
                kind = pred.get("kind")
                matched_any = False
                if kind == "event":
                    for ev in corpus["events"]:
                        if _event_matches(pred, ev):
                            matched_any = True
                            evidences.append(ev.get("raw") or ev.get("message", ""))
                            break
                elif kind == "pod":
                    for pod in corpus["pods"]:
                        if _pod_matches(pred, pod):
                            matched_any = True
                            evidences.append(pod.get("raw", ""))
                            break
                elif kind == "describe":
                    for d in corpus["describes"]:
                        ev = _describe_matches(pred, d)
                        if ev:
                            matched_any = True
                            evidences.extend(ev[:1])
                            break
                else:
                    fired = False  # unknown predicate kind: fail closed
                    break
                if not matched_any:
                    fired = False
                    break
            if fired and rule.get("id") not in seen:
                seen.add(rule.get("id", ""))
                fix = rule.get("suggested_fix", "")
                if rule.get("manual_confirm") and "需人工确认" not in fix:
                    fix += "（需人工确认）"
                findings.append({
                    "finding": rule.get("finding", ""),
                    "scenario": scenario,
                    "rule_id": rule.get("id", ""),
                    "evidence": [e.strip() for e in evidences if e.strip()][:5],
                    "severity": rule.get("severity", "medium"),
                    "suggested_fix": fix,
                    "confidence": rule.get("confidence", 0.5),
                    "manual_confirm": bool(rule.get("manual_confirm")),
                })
    findings.sort(key=lambda f: (order.get(f["severity"], 1), -f["confidence"]))
    return {"findings": findings, "missing_inputs": missing_hints(corpus),
            "corpus_summary": {"pods": len(corpus["pods"]), "events": len(corpus["events"]),
                               "describes": len(corpus["describes"]),
                               "endpoints_tables": len(corpus["endpoints"]),
                               "pvcs": len(corpus["pvcs"])},
            "rules_evaluated": evaluated}


# ---------------------------------------------------------------- CLI

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="offline kubectl-output triage parser")
    ap.add_argument("--file", help="file with pasted kubectl output (default: stdin)")
    ap.add_argument("--diagnose", action="store_true",
                    help="run knowledge/rules.yaml over the parsed corpus")
    ap.add_argument("--rules", default=str(DEFAULT_RULES), help="path to rules.yaml")
    args = ap.parse_args(argv)

    if args.file:
        try:
            text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            print(json.dumps({"error": str(e)}), file=sys.stderr)
            return 2
    else:
        text = sys.stdin.read()
    if not text.strip():
        print(json.dumps({"error": "empty input"}), file=sys.stderr)
        return 2

    segments = split_segments(text)
    corpus = build_corpus(segments)
    if not segments:
        corpus["warnings"].append(
            "no recognizable kubectl output found (expected `get` tables or `describe` "
            "blocks); pass the raw output through to the LLM instead")
    result: dict = {"parsed": {k: corpus[k] for k in
                               ("pods", "events", "endpoints", "pvcs", "describes",
                                "other_tables")},
                    "warnings": corpus["warnings"],
                    "missing_inputs": missing_hints(corpus)}
    if args.diagnose:
        rules_doc = load_rules(Path(args.rules))
        result["diagnosis"] = diagnose(corpus, rules_doc)
    print(json.dumps(result, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())