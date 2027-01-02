"""End-to-end smoke test: a real MCP stdio session against this repository.

Run standalone (`python mcp/tests/test_smoke.py`) or under pytest:
    uv run --with mcp>=2 --with pytest pytest mcp/tests -q

Env:
    HERMES_SEC_SKILLS_ROOT   repo root to serve (default: two levels up)
    HERMES_SEC_MCP_PYTHON    interpreter that has hermes_sec_mcp importable
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp.client.stdio import stdio_client

from mcp import ClientSession, StdioServerParameters

REPO = Path(os.environ.get("HERMES_SEC_SKILLS_ROOT",
                           Path(__file__).resolve().parents[2])).resolve()
PY = os.environ.get("HERMES_SEC_MCP_PYTHON", sys.executable)
FAKE_CFG = Path(os.environ.get("TMPDIR", "/tmp")) / "smoke_client.config"
CHEcks: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHEcks.append((name, bool(ok), detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  | {detail}" if detail and not ok else ""))


def text_of(result) -> str:
    parts = []
    for c in result.content:
        parts.append(getattr(c, "text", "") or "")
    return "\n".join(parts)


def blocked_of(result) -> dict:
    try:
        return json.loads(text_of(result))
    except (json.JSONDecodeError, TypeError):
        return {}


async def run() -> None:
    FAKE_CFG.write_text(
        "declare root\n{\n\tstring Hostname 203.0.113.10\n\tstring Port 8443\n"
        "\tstring Hub L2\n\tstring Username <account>\n"
        "\tstring EncryptedPassword 0123456789abcdef0123456789abcdef01234567\n}\n",
        encoding="utf-8")

    env = {**os.environ}
    if not os.environ.get("HERMES_SEC_MCP_ISOLATED"):
        # source checkout: make the package importable without installing it
        env["PYTHONPATH"] = str(REPO / "mcp" / "src")
    args = ["-m", "hermes_sec_mcp"]
    if not os.environ.get("HERMES_SEC_MCP_USE_BUNDLED"):
        args += ["--root", str(REPO)]
    params = StdioServerParameters(command=PY, args=args, env=env)
    async with stdio_client(params) as (read, write), ClientSession(read, write) as s:
            init = await s.initialize()
            check("initialize handshake", getattr(init, "server_info", None).name == "hermes-sec-mcp",
                  f"server_info={getattr(init, 'server_info', None)!r}")

            tools = sorted(t.name for t in (await s.list_tools()).tools)
            check("6 tools exposed", len(tools) == 6, str(tools))
            check("tool names", tools == ["get_skill", "list_scripts", "list_skills", "read_file",
                                          "run_script", "search"], str(tools))

            reg = json.loads(text_of(await s.call_tool("list_skills", {})))
            check("4 skills discovered", reg["count"] == 4, str(reg.get("count")))
            names = [x["skill"] for x in reg["skills"]]
            check("skills are the repo ones", names == ["ip-ban-enforcement", "k8s-triage",
                                                        "linux-threat-hunter",
                                                        "softether-c2-detection"], str(names))

            skill_md = text_of(await s.call_tool("get_skill", {"skill": "softether-c2-detection"}))
            check("get_skill returns SKILL.md", len(skill_md) > 3000 and "SoftEther" in skill_md,
                  f"{len(skill_md)} chars")
            en = text_of(await s.call_tool("get_skill", {"skill": "softether-c2-detection", "lang": "en"}))
            check("get_skill lang=en", len(en) > 3000 and "SoftEther" in en, f"{len(en)} chars")

            sc = json.loads(text_of(await s.call_tool("list_scripts", {"skill": "softether-c2-detection"})))
            rows = {r["script"]: r for r in sc["scripts"]}
            check("7 softether scripts", len(rows) == 7, str(list(rows)))
            check("root flag detected", rows["scan_host_iocs.sh"]["needs_root"] is True)
            check("read-only skill has no writers",
                  not any(r["writes"] for r in sc["scripts"]), str([k for k, r in rows.items() if r["writes"]]))

            run = json.loads(text_of(await s.call_tool("run_script", {
                "skill": "softether-c2-detection", "script": "parse_client_config.py",
                "args": [str(FAKE_CFG)]})))
            check("run_script executes a python tool", run.get("exit_code") == 0, str(run)[:300])
            check("run_script output parsed config", "203.0.113.10" in run.get("output", ""),
                  run.get("output", "")[:200])

            write_block = blocked_of(await s.call_tool("run_script", {
                "skill": "linux-threat-hunter", "script": "auto_block.sh"}))
            check("host-modifying script refused", write_block.get("blocked") == "host-modifying script",
                  str(write_block))

            trav = await s.call_tool("run_script", {"skill": "softether-c2-detection",
                                                    "script": "../../README.md"})
            check("path traversal rejected", getattr(trav, "is_error", True) is True, text_of(trav)[:120])

            res = [str(r.uri) for r in (await s.list_resources()).resources]
            check("index resource listed", "skill://index" in res, str(res[:4]))
            tpl = [getattr(t, "uri_template", getattr(t, "uriTemplate", "")) 
                   for t in (await s.list_resource_templates()).resource_templates]
            check("resource template registered",
                  any("skill://" in t and "{" in t for t in tpl), str(tpl))

            scoring = await s.read_resource("skill://softether-c2-detection/knowledge/scoring.yaml")
            body = scoring.contents[0].text
            check("resource read (scoring.yaml)", "virtual_iface" in body and "thresholds" in body,
                  f"{len(body)} chars")

            hit = json.loads(text_of(await s.call_tool("search", {"query": "变异系数",
                                                                  "skill": "softether-c2-detection"})))
            check("search finds docs", bool(hit["hits"]), str(hit)[:200])

            rf = text_of(await s.call_tool("read_file", {
                "skill": "softether-c2-detection", "path": "references/scoring-and-coverage.md"}))
            check("read_file works", len(rf) > 500, f"{len(rf)} chars")

            bad = await s.call_tool("read_file", {"skill": "softether-c2-detection", "path": "../README.md"})
            check("read_file traversal rejected", getattr(bad, "is_error", True) is True, text_of(bad)[:120])


def main() -> int:
    asyncio.run(run())
    failed = [c for c in CHEcks if not c[1]]
    print(f"\n{len(CHEcks) - len(failed)}/{len(CHEcks)} checks passed")
    return 1 if failed else 0


def test_smoke() -> None:
    assert main() == 0


if __name__ == "__main__":
    raise SystemExit(main())
