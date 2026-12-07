#!/usr/bin/env bash
# 采集 + 分析一体化：抓 N 秒流量 → 跑流量特征分析 → 删 pcap
# 用法: sudo bash capture_and_analyze.sh [网卡|auto] [秒数=60] [过滤表达式]
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
IFACE="${1:-auto}"; SECS="${2:-60}"; FILTER="${3:-tcp}"

if [ "$IFACE" = auto ]; then
  IFACE=$(ip route show default | awk '/default/{print $5; exit}')
fi
[ -n "$IFACE" ] || { echo "找不到默认出网网卡"; exit 1; }
command -v tshark >/dev/null || { echo "需要 tshark：dnf install -y wireshark-cli"; exit 2; }

PCAP=$(mktemp /tmp/traffic-XXXXXX.pcap)
trap 'rm -f "$PCAP"' EXIT

echo "[1/3] 在 $IFACE 抓取 ${SECS}s（过滤: $FILTER）"
timeout $((SECS + 10)) tcpdump -i "$IFACE" -w "$PCAP" -s 96 "$FILTER" 2>/dev/null &
TCPDUMP_PID=$!
sleep "$SECS"
kill "$TCPDUMP_PID" 2>/dev/null; wait "$TCPDUMP_PID" 2>/dev/null
SIZE=$(stat -c%s "$PCAP" 2>/dev/null || echo 0)
[ "$SIZE" -gt 100 ] || { echo "抓到的包太少（${SIZE} 字节），检查网卡/过滤条件"; exit 3; }

echo "[2/3] 采集 ${SIZE} 字节，开始分析"
echo
echo "[3/3] 特征分析"
python3 "$DIR/analyze_traffic_features.py" "$PCAP" "${4:---min-pkts=50}"

