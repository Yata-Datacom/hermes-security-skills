"""hermes-sec-mcp — expose a skill repository (SKILL.md + scripts + knowledge + references)
to any MCP client.

Tools are read-only by default. Scripts that change host state are refused unless the
server is started with --allow-write *and* the caller passes confirm=true.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from . import repo as R

VERSION = "0.1.0"
MAX_OUTPUT = 12_000          # chars returned inline; the rest goes to an artifact file
ARTIFACT_DIR = Path(os.environ.get("HERMES_SEC_MCP_ARTIFACTS", Path.home() / ".cache" / "hermes-sec-mcp"))

INSTRUCTIONS = """\
Security skill repository exposed as tools/resources.

Ground rules:
1. These tools execute real detection/forensics scripts. Read the SKILL.md
   (get_skill) before acting on findings — the judgement rules live there, not here.
2. 'run_script' is for read-only triage on a POSIX host. Scripts that write to the
   host (blocking IPs, editing iptables/ipset, DB writes) are refused unless the
   operator started this server with --allow-write and the call sets confirm=true.
3. Long outputs are truncated inline; the full text is written to an artifact file
   whose path is returned. Read that file instead of re-running the script.
4. Findings are hypotheses. Confirm with a second, independent signal before
   recommending containment.
"""


def _dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1)


def _cap(text: str, tag: str) -> str:
    if len(text) <= MAX_OUTPUT:
        return text
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    f = ARTIFACT_DIR / f"{tag}-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    f.write_text(text, encoding="utf-8")
    return (
        text[:MAX_OUTPUT]
        + f"\n\n[truncated: {len(text)} chars total -> {f}]\n"
        + "Read that file (or a range of it) instead of re-running the script."
    )


def build(root: Path, allow_write: bool = False) -> MCPServer:
    root = root.resolve()
    known = [s.name for s in R.skills(root)]

    mcp = MCPServer(
        name="hermes-sec-mcp",
        version=VERSION,
        instructions=INSTRUCTIONS,
        description=f"Skill repository at {root.as_posix()} ({len(known)} skills: {', '.join(known)})",
    )

    # ---------------------------------------------------------------- tools
    @mcp.tool(description="List skills in the repository with script/knowledge/reference counts.")
    def list_skills() -> str:
        out = []
        for d in R.skills(root):
            out.append({
                "skill": d.name,
                "description": R.description(d)[:240],
                "scripts": [p.name for p in R.scripts(d)],
                "knowledge": sorted(p.name for p in (d / "knowledge").glob("*")) if (d / "knowledge").is_dir() else [],
                "references": sorted(p.name for p in (d / "references").glob("*")) if (d / "references").is_dir() else [],
                "has_english": (d / "SKILL.en.md").exists(),
            })
        return _dump({"root": root.as_posix(), "count": len(out), "skills": out})

    @mcp.tool(description="Return a skill's SKILL.md (judgement rules, workflow, red lines). lang='en' for SKILL.en.md.")
    def get_skill(skill: str, lang: str = "zh") -> str:
        d = R.find_skill(root, skill)
        f = d / ("SKILL.en.md" if lang.lower().startswith("en") else R.MARKER)
        if not f.exists():
            return f"{f.name} not present in {skill}; try lang='zh'"
        return _cap(f.read_text(encoding="utf-8", errors="replace"), f"{skill}-skill")

    @mcp.tool(description="List a skill's scripts with safety flags: needs_root, writes, posix_only, runs_here.")
    def list_scripts(skill: str) -> str:
        d = R.find_skill(root, skill)
        rows = []
        for p in R.scripts(d):
            info = R.classify(p)
            info.update({"script": p.name, "bytes": p.stat().st_size})
            rows.append(info)
        return _dump({"skill": skill, "host": {"posix": R.is_posix(), "linux": R.is_linux(),
                                               "root": R.is_root(), "allow_write": allow_write},
                      "scripts": rows})

    @mcp.tool(description=(
        "Run one script from a skill's scripts/ directory (read-only triage). Refused for "
        "host-modifying scripts unless the server has --allow-write and confirm=true. "
        "Returns stdout/stderr plus exit code; long output is spilled to an artifact file."
    ))
    def run_script(skill: str, script: str, args: list[str] | None = None, confirm: bool = False) -> str:
        d = R.find_skill(root, skill)
        target = R.safe_child(d / "scripts", script)
        if not target.is_file() or target.suffix not in R.SCRIPT_SUFFIXES:
            raise ValueError(f"not a runnable script: {script}")
        info = R.classify(target)
        if info["writes"] and not (allow_write and confirm):
            return _dump({"blocked": "host-modifying script", "script": script,
                          "why": "refused so an agent cannot change firewall/ipset/DB state unattended",
                          "to_run": "start the server with --allow-write and pass confirm=true"})
        if not info["runs_here"]:
            return _dump({"blocked": "requires POSIX shell", "script": script,
                          "host": sys.platform, "hint": "run this on the target Linux host, or use --transport http there"})
        if info["needs_root"] and not R.is_root() and not confirm:
            return _dump({"blocked": "needs root", "script": script,
                          "hint": "re-run as root on the target host, or pass confirm=true to try anyway"})
        cmd = ([sys.executable, str(target)] if target.suffix == ".py" else ["bash", str(target)])
        cmd += list(args or [])
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
        try:
            r = subprocess.run(cmd, check=False, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=180, cwd=str(d), env=env)
        except subprocess.TimeoutExpired:
            return _dump({"script": script, "timeout_s": 180, "hint": "long-running capture? run it on the host"})
        body = (r.stdout or "") + (f"\n[stderr]\n{r.stderr}" if (r.stderr or "").strip() else "")
        return _dump({"script": script, "exit_code": r.returncode,
                      "output": _cap(body or "(no output)", f"{skill}-{Path(script).stem}")})

    @mcp.tool(description="Full-text search across a skill's docs (or the whole repo). Returns file:line: match.")
    def search(query: str, skill: str | None = None, limit: int = 40) -> str:
        if not query.strip():
            raise ValueError("empty query")
        base = R.find_skill(root, skill) if skill else root
        needle, hits = query.lower(), []
        for f in sorted(base.rglob("*")):
            if not f.is_file() or f.suffix not in R.TEXT_SUFFIXES or "scripts" in f.parts:
                continue
            for i, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if needle in line.lower():
                    hits.append(f"{f.relative_to(root).as_posix()}:{i}: {line.strip()[:200]}")
                    if len(hits) >= max(1, min(limit, 200)):
                        return _dump({"query": query, "hits": hits, "truncated": True})
        return _dump({"query": query, "hits": hits, "truncated": False})

    @mcp.tool(description="Read any text file inside a skill (knowledge/, references/, SKILL*.md).")
    def read_file(skill: str, path: str) -> str:
        d = R.find_skill(root, skill)
        target = R.safe_child(d, *[p for p in path.replace("\\", "/").split("/") if p])
        if not target.is_file():
            raise ValueError(f"no such file in {skill}: {path}")
        if target.stat().st_size > 400_000:
            return _cap(target.read_text(encoding="utf-8", errors="replace"), f"{skill}-{target.stem}")
        return target.read_text(encoding="utf-8", errors="replace")

    # ------------------------------------------------------------ resources
    @mcp.resource("skill://index", mime_type="application/json",
                  description="Machine-readable index of every skill and file in this repository.")
    def resource_index() -> str:
        return _dump([{
            "skill": d.name,
            "description": R.description(d)[:240],
            "files": [f.relative_to(d).as_posix() for f in sorted(d.rglob("*"))
                      if f.is_file() and (f.name.startswith("SKILL.")
                                          or f.relative_to(d).parts[0] in R.EXTRA_DIRS)],
        } for d in R.skills(root)])

    # {+path} (reserved expansion) is required: a plain {path} cannot match
    # a multi-segment value like "knowledge/scoring.yaml".
    @mcp.resource("skill://{skill}/{+path}", mime_type="text/markdown",
                  description="Any doc/config inside a skill, e.g. skill://softether-c2-detection/knowledge/scoring.yaml")
    def resource_file(skill: str, path: str) -> str:
        d = R.find_skill(root, skill)
        target = R.safe_child(d, *[p for p in path.replace("\\", "/").split("/") if p])
        if not target.is_file() or target.suffix not in R.TEXT_SUFFIXES:
            raise ValueError(f"not a readable text file: skill://{skill}/{path}")
        return target.read_text(encoding="utf-8", errors="replace")

    return mcp
