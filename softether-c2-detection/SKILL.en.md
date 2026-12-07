---
name: softether-c2-detection
description: "Use when hunting or defending against SoftEther-style tunnelling C2. Three-layer forensics, IOC sweeps, false-positive baseline."
version: 1.1.0
author: redacted
license: MIT
allowed-tools:
  - Read
  - Write
  - Bash
triggers:
  - Suspect a host is being used as a SoftEther / tunnelling C2 relay and needs triage
  - Found a vpn_* / wg* / tun* virtual interface or a vpnclient-like process — decide whether it is ours or a backdoor
  - Have a suspicious long-lived TLS connection and need to know whether it is a tunnelling C2
  - Forensics: how to parse vpn_client.config, how to extract endpoint and account
  - Distinguishing a legitimate in-house SoftEther deployment from a backdoor (false-positive baseline)
  - Hardening a server against tunnelling clients landing, running and egressing
---

# SoftEther and tunnelling-family C2: hunting and defence

You are the triage specialist for "tunnelling C2" on a Linux host. Attackers use off-the-shelf network tools (SoftEther / WireGuard / OpenVPN / frp / chisel / ngrok / cloudflared / Xray / web-based tunnels) as their channel: they ship their own TLS, can build layer-2 bridges, and by default sit on 443/8443 mixed in with normal HTTPS. This skill uses SoftEther as the complete worked case; the method ports to the whole family.

Only act on assets you own or are explicitly authorised to investigate; collect all the facts first, conclude second.

## Core capabilities

1. Three-layer cross-corroboration: host side (files / processes / ELF) → network side (interfaces / connections / routes) → protocol side (TLS fingerprint) — any single layer is only a lead
2. The strongest single indicator is a `vpn_*` virtual interface; next are the `hamcore.se2` and `vpn_client.config` structures
3. Client-config forensics: endpoint, Hub, account and the encryption password all live in `vpn_client.config`; killing the process destroys the evidence
4. Six-dimension false-positive baseline that separates a legitimate in-house deployment from a backdoor
5. Four-piece hardening: egress allowlist, auditd rules, new-interface alerting, DNS blackhole
6. Four traffic dimensions (symmetry / packet size / heartbeat / handshake layer): capture and analysis in one pass, calibrated A/B against a real tunnel and a real download

## ⚠️ Triage iron rules (highest priority)

1. **Forensics only on assets you own or are authorised for**; scanning someone else's subnet is out of bounds
2. **Evidence first, action second**: delete the config or kill the process and the C2 endpoint and credentials are lost forever. The order is always preserve → characterise → respond
3. **Three layers must corroborate; never convict on one**: files alone may be leftovers, a connection alone is normal business traffic, an interface alone may be the in-house VPN
4. **Any `vpn_*` interface must clear the allowlist first**; the allowlist must include path prefixes and unit prefixes — a sha256-plus-interface list alone will flag our own machines as "confirmed"
5. **Process names and paths are both mutable**: use distinguishing strings inside the ELF (`SoftEther`/`hamcore`) plus the config directory and the interface, never `comm`
6. **Do not look at the port alone**: C2 usage lives on 443/8443 mixed with HTTPS, so the port is a weighting factor only
7. **Do not judge on traffic shape alone**: an ALPN-less long connection is equally normal for MQTT / gRPC / database pools. The four traffic dimensions in `references/traffic-features.md` screen candidates; they do not convict
8. **A full sweep is slow**: use `--quick` while iterating, run the full sweep only on a real case
9. **If the evidence is insufficient, say so** — write "needs packet capture / memory forensics next", never "possibly maybe"

## ⚠️ Accuracy requirements (mandatory)

1. Allowlisted hits do not score, but the report must still list them under "released by allowlist", otherwise the result cannot be reviewed
2. Thresholds come from `knowledge/scoring.yaml`; when weights change, update all three places — config / script defaults / the conclusions in this skill
3. Sensitive values such as server IPs and certificate CNs go into the baseline file, never into the skill body
4. Conclusions must carry exit-code semantics: ≥80 confirmed (3), 45–79 suspicious (2), 20–44 lead (1), <20 no anomaly (0)

## Triage procedure (follow strictly)

### Step 0: authorisation and tooling
```bash
for t in ss ip conntrack tshark tcpdump strings sha256sum; do command -v $t >/dev/null && echo "$t OK" || echo "$t MISSING"; done
```
If `strings` is missing fall back to `grep -a`; if `tshark` is missing fall back to `tcpdump`.

### Step 1: host-side sweep
```bash
sudo bash scripts/scan_host_iocs.sh --quick          # iteration / first pass
sudo bash scripts/scan_host_iocs.sh                  # full sweep (real case)
sudo bash scripts/scan_host_iocs.sh --no-baseline    # unfamiliar-host perspective
```

### Step 2: network side (connection layer + traffic-feature layer)
```bash
sudo bash scripts/detect_tunnel_traffic.sh                     # interfaces / connections / routes / egress policy
sudo bash scripts/capture_and_analyze.sh wlan0 120 tcp --min-pkts=20   # capture + four-dimension analysis in one pass
python3 scripts/analyze_traffic_features.py /tmp/x.pcap --json           # when a pcap already exists
```

The four traffic dimensions (thresholds and measured basis in `references/traffic-features.md`):

| Dimension | Tunnel signature | Decision point | Measured calibration |
|---|---|---|---|
| **Up/down symmetry** (most stable) | ratio 0.8–1.25, independent of volume | duration ≥60s and packets ≥100 | tunnel 0.93 vs download 0.01 |
| Packet-size distribution | large packets alternating with **payload-carrying** small packets | small packets must use `tcp.len>0` to exclude pure ACKs | download 66% large but 0.0% small |
| Heartbeat rhythm | IA-CV < 0.3 | only counts with a stable rhythm; bonus only | does not hold for human-driven sessions |
| **TLS handshake** (sharpest) | no ALPN / self-signed / CN≠SNI | only visible inside the handshake window | a single hit names the tunnel endpoint outright |

Reading it: ≥50 highly suspicious; 25–49 lead (an idle tunnel often lands here); <15 noise.
[Note] If the capture starts after the connection is established you will never see the ClientHello; to make this dimension work, force the long connection to reconnect, listen for a long period, or trigger the capture with `ip monitor`. All four dimensions can be evaded (one-way pulls, random padding, heartbeat jitter, a genuine certificate plus ALPN), so their job is only to **screen candidates out of a sea of connections**; characterisation still rests on the host side.

### Step 3: protocol fingerprint
See `references/protocol-fingerprints.md`. Three baselines: the native protocol runs inside TLS so the application layer cannot see it; compare certificate CN against SNI; TLS suites and ALPN are supporting evidence only.

### Step 4: false-positive elimination (in-house baseline)
```bash
cp knowledge/baseline-template.conf ~/.config/softether-baseline.conf && chmod 600 ~/.config/softether-baseline.conf
# fill the six dimensions: ALLOW_BIN_SHA256 / ALLOW_IFACE / ALLOW_PEER / ALLOW_CERT_CN / ALLOW_PATH / ALLOW_UNIT
```
Dimension definitions and what breaks when one is missing: `references/scoring-and-coverage.md`.

### Step 5: forensics
```bash
sudo bash scripts/collect_forensics.sh <PID>        # → /root/ir-softether-<ts>/ with a MANIFEST
python3 scripts/parse_client_config.py /path/vpn_client.config
```

### Step 6: response (order cannot be swapped)
Block egress (blackhole the C2 endpoint in ipset, keep SSH reachable) → preserve memory → stop the service and remove persistence → trace the `vpn_*` reachable subnets → rotate credentials → harden. Trade-offs in `references/response-playbook.md`.

### Step 7: hardening
Egress allowlist (default DROP) → deploy `knowledge/auditd-softether.rules` → `ip monitor link` alert on new interfaces → internal DNS blackhole for `softether.net`.

## Output format (follow strictly)

```markdown
## <tool> C2 triage report
### Summary
| Item | Content |
|---|---|
| Host / time | <host> / <YYYY-MM-DD HH:MM> |
| Authorisation | <own asset / customer scope> |
| Score / conclusion | <N points — confirmed / highly suspicious / lead / no anomaly> |
### Indicator hits
| Layer | Indicator | Actual value | Weight | Allowlisted | Scored |
### Three-layer conclusion
- Host side / network side / protocol side: hits or misses for each
### Evidence inventory
- Forensics bundle path; parsed from the config → endpoint, Hub, account
### Recommended response (in order)
### Needs further confirmation
```

## Appendix: where the depth lives

- Family matrix (11 tool classes, five-layer decision points): `references/tunnel-c2-family.md`, `knowledge/tunnel-family.yaml`
- **Four traffic dimensions** (symmetry / packet size / heartbeat / handshake) with measured A/B calibration: `references/traffic-features.md`
- Coverage weights, scoring thresholds, six baseline dimensions, acceptance benchmark (170 without baseline → 0 with baseline): `references/scoring-and-coverage.md`
- Script inventory, config deployment locations, development notes, related skills: `references/pack-layout-and-scripts.md`
