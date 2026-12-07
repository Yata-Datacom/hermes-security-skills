#!/usr/bin/env bash
# 隧道类 C2 家族泛化扫描（不限于 SoftEther）
# 用法: sudo bash scan_tunnel_family.sh [--quick]
# 输出: 接口 / 配置 / 进程 / 监听 / DNS 五层事实清单（不做定罪）
set -uo pipefail
QUICK=0; [ "${1:-}" = "--quick" ] && QUICK=1
BASELINE="${BASELINE:-$HOME/.config/softether-baseline.conf}"
ALLOW_BIN=""; ALLOW_IFACE=""
if [ -r "$BASELINE" ]; then . "$BASELINE" 2>/dev/null || true; ALLOW_BIN="${ALLOW_BIN_SHA256:-${ALLOW_BIN:-}}"; fi
is_allow_iface() { [ -n "$ALLOW_IFACE" ] && printf '%s\n' $ALLOW_IFACE | grep -qx "$1"; }

FINDINGS=0
say() { printf '%s\n' "$*"; FINDINGS=$((FINDINGS+1)); }

echo "=== 第 1 层：隧道类虚拟接口 ==="
ifaces=$(ip -br link show 2>/dev/null | awk '{print $1}' \
  | grep -E '^(vpn_|wg[0-9]|wg-|tun[0-9]|tap[0-9]|utun|Meta|nordlynx|proton)' || true)
if [ -z "$ifaces" ]; then echo "  无"; else
  for i in $ifaces; do
    addr=$(ip -4 -br addr show "$i" 2>/dev/null | awk '{print $3}')
    if is_allow_iface "$i"; then echo "  [白名单] $i ${addr:-无IPv4}"
    else say "  [接口] $i ${addr:-无IPv4}"; fi
  done
fi

echo; echo "=== 第 2 层：隧道类配置文件 ==="
while IFS= read -r f; do
  [ -n "$f" ] || continue
  hit=$(grep -oiE 'ServerAddr|Endpoint|server_url|PrivateKey|outbounds|wsSettings|peer|Hostname' "$f" 2>/dev/null | sort -u | head -3 | tr '\n' ',')
  say "  [配置] $f  ${hit:-(无已知关键字)}"
done < <(find /etc /opt /usr/local /root /home -maxdepth 4 -type f \
  \( -name '*.ovpn' -o -name 'wg*.conf' -o -name 'frpc.*' -o -name 'vpn_client.config' \
     -o -name 'config.json' -o -name 'config.yaml' -o -name 'ngrok.yml' \) 2>/dev/null | head -30)

echo; echo "=== 第 3 层：进程与 ELF 字符串 ==="
for p in /proc/[0-9]*; do
  pid=${p#/proc/}; exe=$(readlink -f "$p/exe" 2>/dev/null || true); [ -r "$exe" ] || continue
  s=$(sha256sum "$exe" 2>/dev/null | awk '{print $1}')
  if [ -n "$ALLOW_BIN" ] && printf '%s\n' $ALLOW_BIN | grep -qx "$s"; then continue; fi
  if [ "$QUICK" = 0 ]; then
    kw=$(strings -a "$exe" 2>/dev/null | grep -oiE 'wireguard|openvpn|softether|frp|chisel|ngrok|cloudflared|xray|v2ray|shadowsocks|tun2socks' | sort -u | head -3 | tr '\n' ',')
    [ -n "$kw" ] && say "  [ELF] pid=$pid $exe  特征:${kw%,}"
  else
    case "$(cat "$p/comm" 2>/dev/null)" in
      vpnclient|vpncmd|vpnserver|openvpn|frpc|chisel|ngrok|cloudflared|xray|v2ray|shadowsocks-libev|tun2socks|mihomo|clash*)
        say "  [进程] pid=$pid $(cat "$p/comm" 2>/dev/null) $exe" ;;
    esac
  fi
done

echo; echo "=== 第 4 层：监听端口（家族常用） ==="
for port in 992 5555 1194 51820 7000 8388 1080 7890 7891 8443; do
  if ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"; then
    say "  [监听] $port  $(ss -Hltnp 2>/dev/null | awk -v p=":$port$" '$4 ~ p {print $NF}' | head -1)"
  fi
done
ss -Huln 2>/dev/null | awk '{print $4}' | grep -qE ':(51820|51821)$' && say "  [监听/UDP] WireGuard 常见端口 51820/51821 在用"

echo; echo "=== 第 5 层：隧道家族域名 ==="
for d in ngrok.io trycloudflare.com argotunnel.com softether.net; do
  timeout 3 getent hosts "$d" >/dev/null 2>&1 && echo "  [DNS] $d 可解析（不代表在用，需对日志）"
done

echo
echo "=================================================="
echo "五层事实共 $FINDINGS 条。本脚本不做定罪：拿事实回 SKILL.md 评分表与基线比对。"
