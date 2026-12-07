#!/usr/bin/env bash
# SoftEther 取证打包：先保全，后处置（铁律 2）
# 用法: sudo bash collect_forensics.sh [PID]
set -uo pipefail
PID="${1:-}"
TS=$(date +%Y%m%d-%H%M%S)
OUT="/root/ir-softether-$TS"
mkdir -p "$OUT"
echo "[1/6] 输出目录 $OUT"

echo "[2/6] 打包 softether 目录（含 vpn_client.config）"
FOUND=0
for d in /usr/local/softether /opt/softether-client /usr/local/softether-server \
         /usr/local/vpnclient /usr/local/vpnserver /opt/softether /etc/softether "$HOME/.softether"; do
  [ -d "$d" ] || continue
  FOUND=1
  b=$(basename "$d")
  tar -czf "$OUT/dir-$b.tar.gz" -C "$(dirname "$d")" "$b" 2>/dev/null && echo "   + $d"
done
[ "$FOUND" = 0 ] && echo "   ! 未发现 softether 目录（无文件落地或已清理）"

echo "[3/6] 进程快照"
if [ -n "$PID" ] && [ -d "/proc/$PID" ]; then
  mkdir -p "$OUT/proc-$PID"
  for f in maps environ status cmdline; do cp "/proc/$PID/$f" "$OUT/proc-$PID/" 2>/dev/null; done
  ls -l "/proc/$PID/fd" > "$OUT/proc-$PID/fd-list.txt" 2>/dev/null
  echo "   + /proc/$PID（进程未杀，供离线分析）"
else
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    echo "$(cat $p/comm 2>/dev/null) $(readlink -f $p/exe 2>/dev/null)" | grep -qiE 'vpn|softether' \
      && echo "   ! 发现进程 $pid（未传 PID，内存未保全；建议重跑：bash collect_forensics.sh $pid）"
  done
fi

echo "[4/6] 网络与防火墙快照"
{ echo '--- ss ---'; ss -tunap; echo '--- conntrack ---'; conntrack -L 2>/dev/null;
  echo '--- route ---'; ip route show table all; echo '--- addr ---'; ip -br addr;
  echo '--- link ---'; ip -br link; } > "$OUT/network.txt" 2>&1
{ iptables-save -c 2>/dev/null; echo '--- nft ---'; nft list ruleset 2>/dev/null;
  echo '--- ipset ---'; ipset list 2>/dev/null; } > "$OUT/firewall.txt" 2>&1

echo "[5/6] 登录与执行史"
{ last -n 50; echo '--- lastb ---'; lastb -n 30 2>/dev/null;
  echo '--- journal(vpn) ---'; journalctl --no-pager -n 500 2>/dev/null | grep -iE 'vpn|softether' | tail -120; } > "$OUT/logins.txt" 2>&1
cp "$HOME/.bash_history" "$OUT/bash_history.txt" 2>/dev/null || true

echo "[6/6] MANIFEST"
cat > "$OUT/README.txt" <<EOF
SoftEther 取证包 $TS
主机 $(hostname) 内核 $(uname -r)
dir-*.tar.gz   安装/配置目录（vpn_client.config 内口令为加密字段）
network.txt    ss/conntrack/route/addr/link
firewall.txt   iptables -c / nft / ipset
logins.txt     last/lastb/journal
下一步: python3 parse_client_config.py $OUT/dir-*/vpn_client.config
EOF
( cd "$OUT" && find . -type f ! -name MANIFEST.sha256 -exec sha256sum {} + | sort -k2 > MANIFEST.sha256 )
chmod 600 -R "$OUT"
echo "完成 $OUT"
( cd "$OUT" && find . -type f | sort | sed 's/^/  /' )
