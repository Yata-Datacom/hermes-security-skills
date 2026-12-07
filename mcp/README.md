# hermes-sec-mcp

**English** | [中文](README.zh-CN.md)

Serve this repository — **[ip-ban-enforcement](../ip-ban-enforcement)**, **[linux-threat-hunter](../linux-threat-hunter)**, **[softether-c2-detection](../softether-c2-detection)** — to any MCP client (Claude Desktop, Cursor, Windsurf, Hermes, your own agent).

The skills stay markdown + shell scripts. This package only adds a **discovery layer**: it walks the repo, turns each skill's docs into MCP resources, and each script into a guarded tool. Nothing is duplicated, so the repo stays the single source of truth — edit a script, restart the server, done.

```
MCP client ──stdio──> hermes-sec-mcp ──> <repo>/<skill>/{SKILL.md, scripts/, knowledge/, references/}
```

## Install & mount

**From git, no clone (recommended).** `uvx` builds the wheel and bundles all three skills:

```jsonc
{
  "mcpServers": {
    "hermes-sec": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Yata-Datacom/hermes-security-skills", "hermes-sec-mcp"]
    }
  }
}
```

**From a local clone** (what you want while editing skills):

```jsonc
{
  "mcpServers": {
    "hermes-sec": {
      "command": "uv",
      "args": ["run", "--with", "mcp>=2", "python", "-m", "hermes_sec_mcp", "--root", "/path/to/hermes-security-skills"],
      "env": { "PYTHONPATH": "/path/to/hermes-security-skills/mcp/src" }
    }
  }
}
```

Windows is fine for the analysis half (config parsing, feature scoring, doc search). Shell-hunting scripts are refused there with a structured `blocked` answer instead of a traceback — run those on the Linux target, or start the server there with `--transport http` (bound to `127.0.0.1` by default).

CLI:

```bash
hermes-sec-mcp                                     # auto-detect repo, stdio
hermes-sec-mcp --root .                            # explicit repo
hermes-sec-mcp --allow-write                       # permit host-modifying scripts (see below)
hermes-sec-mcp --transport http --port 8321        # streamable HTTP, localhost only
```

Root resolution: `--root` → `$HERMES_SEC_SKILLS_ROOT` → skills bundled in the wheel → enclosing git checkout → `~/.hermes/skills`.

## Tools

| Tool | Returns | Notes |
|---|---|---|
| `list_skills()` | JSON: skill, description, scripts, knowledge, references | cheap discovery, call first |
| `get_skill(skill, lang)` | `SKILL.md` (or `SKILL.en.md`) | **judgement rules live here, not in the tools** |
| `list_scripts(skill)` | JSON per script: `needs_root`, `writes`, `posix_only`, `runs_here` | check before running |
| `run_script(skill, script, args, confirm)` | JSON: `exit_code`, `output` (truncated), `blocked` reasons | guarded, see below |
| `search(query, skill?, limit)` | `file:line: text` hits | docs only, never scripts |
| `read_file(skill, path)` | raw text | traversal-guarded |

## Resources

| URI | Content |
|---|---|
| `skill://index` | every skill + its doc/config files |
| `skill://{skill}/{path}` | any doc under that skill, e.g. `skill://softether-c2-detection/knowledge/scoring.yaml` |

Resources are read-only by construction — an agent can pull the scoring rubric, the tunnel-family table or the auditd rules into context without any tool call.

## Safety model

The MCP spec has no approval layer, so this server builds a small one:

1. **Read-only by default.** Anything matching `iptables -A/-I/-D`, `ipset add`, `nft add`, `systemctl stop|disable|restart`, `crontab -`, `INSERT/UPDATE/DELETE`, `rm -rf`, or listed by name (`auto_block.sh`, `ip_ban_sync*.py`, `setup_cron.py`, …) is classified as *host-modifying* and refused.
2. **Two keys for a write.** The operator must start the server with `--allow-write` **and** the call must pass `confirm=true`. One key alone refuses.
3. **Refusals are data, not errors**: `{"blocked": "host-modifying script", "to_run": "…"}` so the model explains instead of retrying.
4. **Platform & privilege are declared up front**: `.sh` on Windows → `blocked: requires POSIX shell`; root-only scripts as non-root → `blocked: needs root` unless `confirm=true`.
5. **Path traversal is rejected** in `run_script`, `read_file`, and resources (`..`, absolute paths, drive letters).
6. **Output budget**: tool output is capped at 12 000 chars; the full text is written to `~/.cache/hermes-sec-mcp/*.txt` and the path returned, so long reports never blow up the context window.
7. **stdio by default** — no listening port, no network surface. `--transport http` binds `127.0.0.1`.

## What it does not do

- **No remote execution.** The server runs scripts *on the machine it is installed on*. It is not an RPC into your fleet; exposing it that way is a separate (much higher-risk) decision.
- **No stateful campaign tracking.** IP-ban state, the `learn.py` case library and baselines still live on the target host — those skills stay useful as skills.
- **No prompts yet.** `SKILL.md` is served as a resource/tool instead of an MCP prompt, which every client can read regardless of prompt support.

## Layout

```
pyproject.toml                     # wheel bundles the three skill dirs
mcp/
├── src/hermes_sec_mcp/
│   ├── repo.py                    # discovery + guards (no MCP import, testable)
│   ├── server.py                  # tools + resources
│   └── __main__.py                # CLI
├── tests/test_smoke.py            # real stdio session against this repo
├── mcp.json.example
├── README.md                      # this file
└── README.zh-CN.md                # 中文版
```

Smoke test:

```bash
uv run --with mcp>=2 --with pytest pytest mcp/tests -q
```

## Gotchas (learned the hard way)

Tested with `mcp` 2.3.0 on Python 3.12, Windows (client) + Linux (target host).

- **Multi-segment resource templates need `{+path}`.** A plain `skill://{skill}/{path}` never matches `skill://x/knowledge/scoring.yaml` — a simple `{path}` variable cannot span `/`. Use `skill://{skill}/{+path}` (reserved expansion) and you get `knowledge/scoring.yaml` as the argument.
- **The SDK rename is snake_case.** Current `mcp` exposes `InitializeResult.server_info`, `ResourceTemplate.uri_template`, `ListResourceTemplatesResult.resource_templates`, `CallToolResult.is_error`. Older examples on the web use camelCase (`serverInfo`, `uriTemplate`, `isError`) — write `getattr(x, "is_error", True)`-style fallbacks in tests so a minor SDK bump doesn't break them.
- **`uvx --from git+https://…` needs a proxy where GitHub is blocked.** Set `HTTPS_PROXY`/`HTTP_PROXY` for the `uvx` process (not just the shell). `uv` caches the built wheel keyed by commit SHA, so the first run clones + builds (~30 s) and later starts are instant.
- **Pass native paths to the subprocess on Windows.** Spawning the server from Git-Bash with `$PWD` gives `/c/Users/...`, which a native `python.exe` cannot open — convert first (`cygpath -m`).
- **stdout is the wire protocol.** Any stray `print()` corrupts the JSON-RPC stream; all logging must go to `stderr` (that is why the startup line looks like `[hermes-sec-mcp 0.1.0] root=…`).
- **`uv build` copies whatever is on disk.** Running a skill script during development drops `scripts/__pycache__/` into the wheel — `.gitignore` already covers `__pycache__/` and `*.pyc`; clean it before building a release.
