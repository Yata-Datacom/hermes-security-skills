#!/usr/bin/env bash
# SoftEther C2 主机侧 IOC 扫描
# 用法: sudo bash scan_host_iocs.sh [--quick] [--no-baseline]
# 退出码: 0=未见异常 1=有线索 2=高度可疑 3=确认
set -uo pipefail

QUICK=0; USE_BASE=1
for a in "$@"; do
  case "$a" in
    --quick) QUICK=1 ;;
    --no-baseline) USE_BASE=0 ;;
  esac
done

BASELINE="${BASELINE:-$HOME/.config/softether-baseline.conf}"
ALLOW_BIN=""; ALLOW_IFACE=""; ALLOW_PEER=""; ALLOW_CN=""; ALLOW_PATH=""; ALLOW_UNIT=""
if [ "$USE_BASE" = 1 ] && [ -r "$BASELINE" ]; then
  . "$BASELINE" 2>/dev/null || true
  ALLOW_BIN="${ALLOW_BIN_SHA256:-${ALLOW_BIN:-}}"
  echo "[基线] 已加载 $BASELINE"
  echo "       路径白名单: ${ALLOW_PATH:-（未配置）}| 单元白名单: ${ALLOW_UNIT:-（未配置）}"
else
  echo "[基线] 未找到 ${BASELINE} —— 所有命中按可疑处理"
fi

SCORE=0; HITS=0; WLN=0; CAT_COUNT=0
# 同类只计一次最高分（避免同一事实反复加权：两个进程、七个 systemd 单元不能各算一次）
declare -A CAT_MAX
declare -A CAT_NAME
hit() {
  local w="$1" layer="$2" name="$3" ev="$4" allow="${5:-}"
  if [ -z "$allow" ] && ev_allowed "$ev"; then allow=1; fi
  if [ -n "$allow" ]; then WLN=$((WLN+1)); printf '  [白名单] %-6s %-26s %s\n' "$layer" "$name" "$ev"; return; fi
  HITS=$((HITS+1))
  printf '  [命中+%-3s] %-6s %-26s %s\n' "$w" "$layer" "$name" "$ev"
  # 同类只计最高分：先减旧值再加新值，避免单类里多个条目叠加
  local old=${CAT_MAX[$name]:-0}
  if [ "$old" -eq 0 ]; then CAT_COUNT=$((CAT_COUNT+1)); fi
  if [ "$old" -lt "$w" ]; then
    SCORE=$((SCORE - old + w))
    CAT_MAX[$name]=$w
  fi
}
sha() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
bin_allowed() { [ -n "$ALLOW_BIN" ] && printf '%s\n' $ALLOW_BIN | grep -qx "$1"; }
# 证据字符串是否命中路径/单元白名单（前缀/子串匹配）
ev_allowed() {
  local ev="$1" p u
  for p in ${ALLOW_PATH:-}; do case "$ev" in "$p"*) return 0 ;; esac; done
  for u in ${ALLOW_UNIT:-}; do case "$ev" in *"$u"*) return 0 ;; esac; done
  return 1
}

# 1. 安装目录
for d in /usr/local/softether /opt/softether-client /usr/local/softether-server \
         /usr/local/vpnclient /usr/local/vpnserver /usr/local/vpnbridge \
         /opt/softether /etc/softether "$HOME/.softether"; do
  [ -d "$d" ] || continue
  allow=""
  while IFS= read -r f; do
    s=$(sha "$f")
    [ -n "$s" ] && bin_allowed "$s" && allow=1 && break
  done < <(find "$d" -maxdepth 2 -type f -perm -u+x 2>/dev/null | head -20)
  hit 15 主机 "安装目录" "$d" "$allow"
done

# 2. 配置文件（凭据价值最高）
while IFS= read -r c; do
  [ -n "$c" ] && hit 20 主机 "配置/内核文件" "$c"
done < <(find /usr/local /opt /etc "$HOME" -maxdepth 4 -type f \
         \( -name 'vpn_client.config' -o -name 'vpn_server.config' \
            -o -name 'vpn_bridge.config' -o -name 'hamcore.se2' \) 2>/dev/null)

# 3. 日志目录
if [ "$QUICK" = 0 ]; then
  while IFS= read -r l; do [ -n "$l" ] && hit 10 主机 "日志目录" "$l"; done \
    < <(find /usr/local /opt /etc -maxdepth 4 -type d \( -name client_log -o -name packet_log \) 2>/dev/null | head -5)
fi

# 4. 进程（comm + cmdline + exe 三查）
for p in /proc/[0-9]*; do
  pid=${p#/proc/}
  [ -d "$p" ] || continue
  comm=$(cat "$p/comm" 2>/dev/null || true)
  exe=$(readlink -f "$p/exe" 2>/dev/null || true)
  # 证据带 exe 路径，才能被路径白名单识别（只报 pid 会绕不过白名单）
  case "$comm" in vpnclient|vpncmd|vpnserver|vpnbridge) hit 20 主机 "进程名 $comm" "$exe（pid=$pid）" ;; esac
  case "$exe" in *softether*|*vpnclient*|*vpnserver*) hit 20 主机 "进程路径" "$exe（pid=$pid）" ;; esac
  cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null || true)
  case "$cmd" in *vpncmd*|*vpnclient*|*vpnserver*) hit 10 主机 "命令行" "pid=$pid ${cmd:0:80}" ;; esac
done

# 5. ELF 特征（改名也能抓）
if [ "$QUICK" = 0 ]; then
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}; exe=$(readlink -f "$p/exe" 2>/dev/null || true)
    [ -r "$exe" ] || continue
    s=$(sha "$exe")
    if [ -n "$s" ] && bin_allowed "$s"; then
      hit 25 主机 "ELF 含 SoftEther" "pid=$pid $exe (sha256 白名单)" allow; continue
    fi
    if command -v strings >/dev/null && strings -a "$exe" 2>/dev/null | grep -qiE 'SoftEther|hamcore\.se2'; then
      hit 25 主机 "ELF 含 SoftEther" "pid=$pid $exe"
    elif grep -qa 'SoftEther' "$exe" 2>/dev/null; then
      hit 25 主机 "ELF 含 SoftEther" "pid=$pid $exe"
    fi
  done
fi

# 6. 持久化
for u in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service; do
  [ -r "$u" ] || continue
  grep -qiE 'vpnclient|vpnserver|softether' "$u" 2>/dev/null && hit 20 主机 "systemd 单元" "$u"
done
for c in /etc/crontab /etc/cron.d/* "$HOME/.bashrc" /etc/rc.local /etc/ld.so.preload; do
  [ -r "$c" ] || continue
  grep -qiE 'vpnclient|vpnserver|softether' "$c" 2>/dev/null && hit 20 主机 "持久化" "$c"
done

# 7. 虚拟接口（最强单点判据）
found_iface=0
for i in $(ip -br link show 2>/dev/null | awk '{print $1}' | grep -E '^vpn_' || true); do
  found_iface=1
  addr=$(ip -4 -br addr show "$i" 2>/dev/null | awk '{print $3}')
  allow=""
  [ -n "$ALLOW_IFACE" ] && printf '%s\n' $ALLOW_IFACE | grep -qx "$i" && allow=1
  hit 30 主机 "vpn_* 虚拟接口" "$i ${addr:-无 IPv4}" "$allow"
done
[ "$found_iface" = 0 ] && echo "  [  —  ] 主机 无 vpn_* 虚拟接口"

# 8. 监听端口
if [ "$QUICK" = 0 ]; then
  for port in 992 5555 1194 8443 34710; do
    if ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"; then
      hit 10 主机 "本机监听 $port" "$(ss -Hltnp 2>/dev/null | awk -v p=":$port$" '$4 ~ p {print $NF}' | head -1)"
    fi
  done
fi

echo
echo "=================================================="
printf '命中 %d 条（去重后 %d 类）| 白名单放行 %d 项 | 总分 %d / 150\n' "$HITS" "$CAT_COUNT" "$WLN" "$SCORE"
if   [ "$SCORE" -ge 80 ]; then echo '结论：确认（立即取证 + 处置）'; rc=3
elif [ "$SCORE" -ge 45 ]; then echo '结论：高度可疑（先取证再决定）'; rc=2
elif [ "$SCORE" -ge 20 ]; then echo '结论：有线索（记录 + 加强监控）'; rc=1
else                            echo '结论：未见异常'; rc=0
fi
echo "SCORE=$SCORE HITS=$HITS WHITELISTED=$WLN"
exit "$rc"
