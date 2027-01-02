<div align="center">

![CI](https://github.com/Yata-Datacom/hermes-security-skills/actions/workflows/ci.yml/badge.svg)

# Security Operations Skills

**Three drop-in security skills for AI agents — IP-ban orchestration with threat-intent analysis, Linux threat hunting (ICMP/DNS tunnels, C2 beacons, DGA domains), and SoftEther-style tunnelling-C2 triage, forensics and defence — plus `k8s-triage`, an ops troubleshooting triage skill (not a security detector) that diagnoses pasted kubectl output offline.**

<sub>[**English**](README.md) · [**简体中文**](README.zh-CN.md)</sub>

<img src="https://img.shields.io/badge/License-MIT-8FBCBB?style=flat-square" alt="MIT" />
<img src="https://img.shields.io/badge/Python-3.9%2B-8FBCBB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+" />
<img src="https://img.shields.io/badge/Platform-Linux-88C0D0?style=flat-square&logo=linux&logoColor=white" alt="Linux" />
<img src="https://img.shields.io/badge/Role-Defensive%20Security-5E81AC?style=flat-square" alt="Defensive security" />

</div>

Four skills, each a self-contained package (`SKILL.md` + `scripts/` + `knowledge/` + `references/`) that an AI agent can load directly. The three security skills are production-tested versions, genericised and sanitised for public release; `k8s-triage` is an operations troubleshooting package (排障 triage，非安全检测).

| Skill | Role | Core capabilities |
|---|---|---|
| [`ip-ban-enforcement`](./ip-ban-enforcement) | Attack-source triage and ban execution | Six-mode ban engine (full sync / daily delta / IPS signature scan / data analysis / trend report / auto maintenance); **threat-intent analysis engine** (4 features → 5 intent classes + confidence; dual output: real-time ban tagging + daily attacker profile); ASN discovery with subnet-level blocking; residential-ISP false-positive exemption; GeoIP cache; aging verification |
| [`linux-threat-hunter`](./linux-threat-hunter) | Advanced Linux threat hunting | Trusts raw packet length and behaviour, **not** vendor alerts: ICMP tunnel / DNS tunnel / C2 beacon (interval coefficient of variation) / DGA domains (4-dimension score) / anomalous egress; behaviour scorer; auto-block (OUTPUT + FORWARD chains, timed release); self-learning case library |
| [`softether-c2-detection`](./softether-c2-detection) | Tunnelling C2 triage and defence (SoftEther worked case) | Three-layer corroboration — host (files / processes / ELF strings) → network (`vpn_*` interfaces, routes, egress) → protocol (TLS CN vs SNI, ALPN) — plus IOC sweeps with a scored verdict; six-dimension false-positive baseline that separates an in-house VPN from a backdoor; `vpn_client.config` forensics (endpoint / Hub / account); four traffic dimensions (up-down symmetry, packet-size mix, heartbeat IA-CV, handshake layer) with measured A/B calibration; host and network IOC scans, forensics collection, response playbook and hardening (egress allowlist, auditd, new-interface alerting, DNS blackhole) |
| [`k8s-triage`](./k8s-triage) | K8s troubleshooting triage (ops; **not** security detection) | Parses pasted `kubectl get/describe/events` text into structured JSON (column-name based, missing-section hints); rule engine (`knowledge/rules.yaml`) over 5 high-frequency scenarios — Pod Pending, CrashLoopBackOff/OOMKilled, ImagePullBackOff, Service without Endpoints, PVC mount failures — findings always cite evidence; strictly read-only: no cluster access, no kubeconfig |

## SecOps dashboard

A static, build-free console that visualises all three skills on **synthetic demo data** ([`dashboard/`](./dashboard), data contract in [`dashboard/SCHEMA.md`](./dashboard/SCHEMA.md)). No backend, no dependencies — serve it with any static server and open it in a browser:

```bash
cd dashboard
python3 -m http.server 8080   # open http://localhost:8080/
```

Every value on screen is synthetic (RFC 5737 documentation IPs, `DEMO-*` hostnames); the console never touches real logs, firewalls or networks. Four views:

<table>
  <tr>
    <td><img src="docs/screenshots/hermes-visual-overview.png" alt="Overview: ban KPIs, intent mix, top source countries, PERMA-BAN list" width="48%"/></td>
    <td><img src="docs/screenshots/hermes-visual-intent.png" alt="Intent analysis: intent timeline and attacker profiles" width="48%"/></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/hermes-visual-hunt.png" alt="Hunting findings: ICMP/DNS tunnel, C2 beacon, DGA detections" width="48%"/></td>
    <td><img src="docs/screenshots/hermes-visual-pipeline.png" alt="Ban orchestration: detected, triaged, intent, banned, observing, cleaned" width="48%"/></td>
  </tr>
</table>

## Design stance

- **Raw evidence only** — no trust in firewall vendor alerts; only capture lengths, byte ratios and raw log lines
- **Degrade, never fail** — `tshark` → `tcpdump`; `ipset` → plain `iptables`; `pyyaml` → built-in default rules
- **Dry-run by default** — destructive actions (ban deletion, rule cleanup) need an explicit flag to write
- **Configuration first** — rules, thresholds, signatures and subnets all live in editable YAML, effective without touching code
- **Code carries its own fallback** — missing config still runs, because sensible defaults are inline

## Install

All directories are standard skill packages:

```bash
# e.g. for Hermes Agent: drop them into the skills directory
cp -r ip-ban-enforcement linux-threat-hunter softether-c2-detection k8s-triage ~/.hermes/skills/
```

Or grab the packaged zips from [Releases](../../releases).

Each skill ships two documents with identical content — `SKILL.md` (Chinese) and `SKILL.en.md` (English). Pick your language; the runtime loads `SKILL.md` by convention.

**It runs without you hand-editing anything** — every config file falls back to built-in defaults (`pyyaml` missing also falls back). Three things are *optional* to tune:

| Config | Required? | Notes |
|---|---|---|
| WAF DB / access-log paths<br>`ip-ban-enforcement/knowledge/thresholds.yaml` | **No** | Ships with generic defaults (`/var/lib/waf/`, `/var/log/nginx/access.log`). Where your actual DB and logs live is best **discovered on the spot by your AI agent** — it has shell access and can trace the process, panel install dir and config files, which beats hand-copying a path |
| Malicious subnet list<br>`ip-ban-enforcement/knowledge/subnets.yaml` | **No preset needed** | This is a **self-growing list**: hits are written in, aging reclaims them. Starting empty is fine — you do not need to copy someone else's intel |
| Behaviour scoring weights & thresholds<br>`linux-threat-hunter/knowledge/rules.yaml` | **Reference only** | What ships was tuned in the author's environment — **for reference only**. Your traffic baseline differs; recalibrate against your own |

> In short: install it and start using it. Config is adjusted as you go, not filled in before you begin.

## Use as an MCP server (optional)

The same three skills also ship as a single MCP server, so Claude Desktop, Cursor, Windsurf, Hermes — or your own agent — can call them as tools instead of pasting markdown:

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

| What you get | Tools |
|---|---|
| Read the playbook & knowledge base | `list_skills`, `get_skill`, `search`, `read_file` |
| Run a detection script | `list_scripts` (shows `needs_root` / `writes` / `posix_only`), `run_script` |

Read-only by default: anything that would change the host (`iptables -A/-I/-D`, `ipset add`, `systemctl stop`, `crontab -`, `rm -rf`, `auto_block.sh`, …) is refused unless the server was started with `--allow-write` **and** the call passes `confirm=true`. Long reports are truncated to 12 000 chars and written to `~/.cache/hermes-sec-mcp/`.

Details, safety model and CLI: **[mcp/README.md](mcp/README.md)**. Don't want it? Ignore it — the skills themselves are pure markdown + shell and work on their own.

## Requirements

- `python3` (standard library mostly) + optional `pyyaml`
- Capture: `tcpdump` (required) / `tshark` (optional, richer fields)
- Blocking: `ipset` (optional) / `iptables`
- Attribution: system `whois`, `ip-api.com` (batch GeoIP)
- Forensics: `strings` (optional, `grep -a` fallback) / `sha256sum`

## Disclaimer

- These are **defensive** security tools: analyse attacks against servers you run, enforce bans, detect covert channels. Use them only on systems you are authorised to manage.
- Every IP, subnet, path and timezone example in this repository is a placeholder or a documentation value (RFC 5737 / private ranges). No real environment data is included.
- MIT License.
