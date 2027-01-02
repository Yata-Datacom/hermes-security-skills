"""k8s-triage MVP tests: parser + rule engine over synthetic fixtures.

All fixtures under fixtures/k8s/ are hand-written synthetic text, no real
cluster data. Red-line checks: the triage script must stay read-only
(repo.write_capable == False, no root tokens).
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
FIXTURES = HERE / "fixtures" / "k8s"
SKILL = REPO / "k8s-triage"
SCRIPT = SKILL / "scripts" / "k8s_triage.py"
RULES = SKILL / "knowledge" / "rules.yaml"


def _load_module():
    spec = importlib.util.spec_from_file_location("k8s_triage", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


triage = _load_module()


def _corpus(name: str):
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return triage.build_corpus(triage.split_segments(text))


def _rule_ids(result):
    return {f["rule_id"] for f in result.get("findings", [])}


def _run_diagnose(corpus):
    rules = triage.load_rules(RULES)
    return triage.diagnose(corpus, rules)


# ---------------------------------------------------------------- positive

def test_pending_insufficient_cpu_fires():
    res = _run_diagnose(_corpus("pending_insufficient_cpu.txt"))
    ids = _rule_ids(res)
    assert "pending-insufficient-cpu" in ids, ids
    top = res["findings"][0]
    assert top["severity"] == "high"
    assert top["evidence"], "finding must cite evidence"


def test_crashloop_oomkilled_fires():
    corpus = _corpus("crashloop_oomkilled.txt")
    res = _run_diagnose(corpus)
    ids = _rule_ids(res)
    assert "crashloop-oomkilled" in ids, ids
    # exit 137 + Last State reason extraction from describe tree
    describes = corpus["describes"]
    assert describes, "describe sections must be parsed"
    containers = describes[0].get("containers", [])
    assert containers, "container states must be extracted"
    last = containers[0].get("last", {})
    assert last.get("reason") == "OOMKilled", last
    assert str(last.get("exit_code", "")) == "137", last


def test_imagepull_not_found_fires():
    res = _run_diagnose(_corpus("imagepull_not_found.txt"))
    ids = _rule_ids(res)
    assert "imagepull-not-found" in ids, ids
    assert "imagepull-errimagepull" in ids, ids


def test_endpoints_empty_fires():
    res = _run_diagnose(_corpus("endpoints_empty.txt"))
    ids = _rule_ids(res)
    assert "endpoints-empty" in ids, ids


def test_pvc_failedmount_fires():
    res = _run_diagnose(_corpus("pvc_failedmount.txt"))
    ids = _rule_ids(res)
    assert "mount-failed" in ids, ids
    assert "mount-multi-attach" in ids, ids


# ---------------------------------------------------------------- negative

NEGATIVE_FIXTURES = [
    "healthy_pods.txt",
    "healthy_describe.txt",
    "healthy_endpoints.txt",
    "healthy_pvc.txt",
    "healthy_mixed.txt",
]


def test_healthy_fixtures_produce_no_high_findings():
    for name in NEGATIVE_FIXTURES:
        res = _run_diagnose(_corpus(name))
        highs = [f for f in res["findings"] if f["severity"] == "high"]
        assert not highs, f"{name} produced high-severity findings: {highs}"


# ---------------------------------------------------------------- engine / safety

def test_missing_inputs_hint_when_describe_absent():
    text = (FIXTURES / "pending_insufficient_cpu.txt").read_text(encoding="utf-8")
    # strip the describe block -> only pods + events tables remain
    lines = text.splitlines()
    idx = next(i for i, l in enumerate(lines) if l.startswith("Name:"))
    corpus = triage.build_corpus(triage.split_segments("\n".join(lines[:idx])))
    hints = triage.missing_hints(corpus)
    assert any("describe" in h for h in hints), hints


def test_parser_columns_not_position():
    corpus = _corpus("pending_insufficient_cpu.txt")
    pods = corpus["pods"]
    assert pods, "pod table must be parsed"
    first = pods[0]
    assert first["STATUS"] == "Pending"
    assert first["RESTARTS"] == "0"
    events = corpus["events"]
    get_events = [e for e in events if e["source"] == "get"]
    assert get_events and get_events[0]["reason"] == "FailedScheduling"
    assert "Insufficient cpu" in get_events[0]["message"]


def test_manual_confirm_marker_appended():
    doc = {"scenarios": {"t": {"rules": [
        {"id": "t1", "when": [{"kind": "pod", "status": "Pending"}],
         "finding": "f", "suggested_fix": "kubectl uncordon node-1",
         "manual_confirm": True}]}}}
    corpus = _corpus("pending_insufficient_cpu.txt")
    res = triage.diagnose(corpus, doc)
    assert res["findings"], "predicate should match the fixture"
    f = res["findings"][0]
    assert f["manual_confirm"] is True
    assert "需人工确认" in f["suggested_fix"]


def test_rules_file_has_manual_confirm_rules():
    doc = triage.load_rules(RULES)
    confirms = [r["id"] for scen in doc.get("scenarios", {}).values()
                for r in (scen or {}).get("rules", []) if r.get("manual_confirm")]
    assert confirms, "write-op rules must require manual confirmation"


def test_script_is_read_only():
    repo_spec = importlib.util.spec_from_file_location(
        "repo", REPO / "mcp" / "src" / "hermes_sec_mcp" / "repo.py")
    repo = importlib.util.module_from_spec(repo_spec)
    repo_spec.loader.exec_module(repo)
    assert not repo.write_capable(SCRIPT), "k8s_triage.py must not look write-capable"
    assert not repo.needs_root(SCRIPT)


def test_cli_json_output():
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--file",
         str(FIXTURES / "pending_insufficient_cpu.txt"), "--diagnose"],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["parsed"]["pods"], "parsed pods expected"
    assert doc["diagnosis"]["findings"], "diagnosis findings expected"
    assert doc["missing_inputs"], "hints expected"
