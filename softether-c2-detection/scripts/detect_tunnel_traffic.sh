#!/usr/bin/env bash
# SoftEther 隧道网络侧检测：虚拟接口 / 长寿命外连 / 无 ALPN / 心跳规律
# 用法: sudo bash detect_tunnel_traffic.sh [--pcap FILE] [--secs N]
set -uo pipefail

PCAP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --pcap) PCAP="$2"; shift 2 ;;
    --secs) shift 2 ;;
    *) shift ;;
  esac
done

BASELINE="${BASELINE:-$HOME/.config/softether-baseline.conf}"
ALLOW_IFACE=""; ALLOW_PEER=""
if [ -r "$BASELINE" ]; then . "$BASELINE" 2>/dev/null || true; else echo "[基线] 未找到 $BASELINE（白名单为空）"; fi

SCORE=0
echo "=== 1. 虚拟接口与路由 ==="
found=0
for i in $(ip -br link show 2>/dev/null | awk '{print $1}' | grep -E '^vpn_' || true); do
  found=1
  st=$(ip -br link show "$i" 2>/dev/null | awk '{print $2}')
  addr=$(ip -4 -br addr show "$i" 2>/dev/null | awk '{print $3}')
  routes=$(ip route show dev "$i" 2>/dev/null | head -5 | tr '\n' ';')
  if [ -n "$ALLOW_IFACE" ] && printf '%s\n' $ALLOW_IFACE | grep -qx "$i"; then
    echo "  [白名单] $i $st ${addr:-无IPv4}"
  else
    echo "  [命中+30] $i $st ${addr:-无IPv4}"
    SCORE=$((SCORE+30))
  fi
  [ -n "$routes" ] && echo "     经此接口可达: $routes"
done
[ "$found" = 0 ] && echo "  无 vpn_* 接口"

if [ -n "$PCAP" ]; then
  echo; echo "=== 2. pcap 分析 ==="
  if ! command -v tshark >/dev/null; then
    echo "  tshark 缺失，降级为 tcpdump 目标统计"
    tcpdump -nr "$PCAP" 2>/dev/null | awk '{print $3" -> "$5}' | sort | uniq -c | sort -rn | head -10 | sed 's/^/  /'
    exit 0
  fi
  echo "  -- 无 ALPN 的 ClientHello（浏览器必带 h2/http1.1） --"
  tshark -r "$PCAP" -Y 'tls.handshake.type==1' -T fields -e ip.dst -e tcp.dstport -e tls.handshake.extensions_alpn_str 2>/dev/null \
    | awk -F'\t' '$3=="" {print "  无ALPN → "$1":"$2; n++} END{if(!n) print "  未发现"}'
  echo "  -- SYN 目标分布 --"
  tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e ip.dst -e tcp.dstport 2>/dev/null \
    | sort | uniq -c | sort -rn | head -10 | sed 's/^/  /'
  echo "  -- 连接间隔 CV（<0.25 且样本>=5 判心跳） --"
  tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e frame.time_epoch -e ip.dst 2>/dev/null \
    | python3 -c '
import sys, statistics, collections
d = collections.defaultdict(list)
for line in sys.stdin:
    p = line.split()
    if len(p) < 2: continue
    d[p[1]].append(float(p[0]))
for dst, ts in d.items():
    ts.sort()
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    if len(gaps) < 5: continue
    mu = statistics.mean(gaps); sd = statistics.pstdev(gaps)
    cv = sd / mu if mu else 9
    print(f"  {dst:16s} 样本{len(ts):3d} 均值{mu:7.1f}s CV={cv:.3f}" + ("  ← 疑似心跳" if cv < 0.25 else ""))
'
  exit 0
fi

echo; echo "=== 2. 已建立的外连（按对端聚合） ==="
ss -tn state established 2>/dev/null | tail -n +2 \
  | awk '{split($4,a,":"); print a[1]}' | sort | uniq -c | sort -rn | head -15 | sed 's/^/  /'

echo; echo "=== 3. 可疑 TLS 端点探查 ==="
for peer in $(ss -tn state established 2>/dev/null | awk 'NR>1{split($4,a,":"); print a[1]}' \
    | grep -vE '^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' | sort -u | head -8); do
  if [ -n "$ALLOW_PEER" ] && printf '%s\n' $ALLOW_PEER | grep -qx "$peer"; then echo "  [白名单] $peer"; continue; fi
  cn=$(timeout 6 openssl s_client -connect "$peer:443" </dev/null 2>/dev/null | openssl x509 -noout -subject 2>/dev/null | head -1)
  body=$(timeout 6 curl -sk "https://$peer/" 2>/dev/null | head -c 200 | tr -d '\n')
  tag=""
  echo "$body" | grep -qiE 'HTTPS Server|Access forbidden' && tag="${tag}[伪HTTPS响应]"
  echo "$body" | grep -qi 'softether' && tag="${tag}[响应含softether关键词+15]" && SCORE=$((SCORE+15))
  printf '  %-16s %s %s\n' "$peer" "${tag:-（无特征）}" "${cn:-证书未取到}"
done

echo; echo "=== 4. 出站策略现状 ==="
iptables -S OUTPUT 2>/dev/null | head -6 | sed 's/^/  /' || true
nft list chain inet filter output 2>/dev/null | head -6 | sed 's/^/  /' || true

echo; echo "=================================================="
echo "网络侧小计 $SCORE 分（需与主机侧脚本合并定论）"
echo "SCORE_NET=$SCORE"
