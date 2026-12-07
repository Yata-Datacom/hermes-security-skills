# 隧道类 C2 家族速查（SoftEther 只是入口）

攻击者用「合法网络工具做通道」是常态。SoftEther 只是其中一种，判断方法可迁移：
**接口 → 配置 → 进程 → 出站 → DNS** 五层，每层都有家族共性。

## 一、总矩阵

| 家族 | 虚拟接口形态 | 传输/端口 | 配置痕迹 | 进程名 | 最强判据 |
|---|---|---|---|---|---|
| **SoftEther** | `vpn_<hub>NN` | TLS，443/8443/992/5555 | `/usr/local/softether*`、`vpn_client.config`、`hamcore.se2` | vpnclient/vpncmd | 接口 + `.se2` |
| **WireGuard** | `wg0`/`wg-*` | UDP 任意端口（常 51820） | `/etc/wireguard/*.conf`、`wg-quick` | `wg`（内核模块无进程） | `wg show` 有非自家 peer |
| **OpenVPN** | `tun0`/`tap0` | TLS，1194/443 | `/etc/openvpn/`、`*.ovpn` | openvpn | 配置路径 + 接口 |
| **frp** | 无（端口转发） | TCP，7000 控制面 + 随机数据面 | `frpc.toml`/`frpc.ini`、`ServerAddr` | frpc/frps | 配置文件 + 到单 IP 多端口 |
| **chisel** | 无 | HTTPS/WebSocket，常 80/443，路径 `/ws` | 单文件二进制、无明显配置 | chisel | HTTP Upgrade 到固定路径 |
| **gost** | 可选 tun | 多协议（-L 参数） | 命令行参数即配置 | gost | 命令行明文 -L/-F |
| **ngrok** | 无 | TLS → `*.ngrok.io` | `~/.ngrok2/ngrok.yml` | ngrok | **DNS 域名** |
| **cloudflared** | 无 | QUIC/TLS → `*.argotunnel.com` | `~/.cloudflared/*.json` | cloudflared | **DNS 域名** |
| **tun2socks / mihomo / clash** | `tun0`/`utun`/`Meta` | 代理链 | `config.yaml`、`/etc/mihomo` | mihomo/clash/tun2socks | 配置 + TUN + 外连代理 |
| **Xray/V2Ray/SS** | 无（socks 端口） | TCP/WS/gRPC | `config.json`（inbounds/outbounds） | xray/v2ray/ss-server | 配置 + 本地 socks 端口 |
| **Web 型隧道**（Neo-reGeorg/Stowaway/Venom） | 无 | HTTP 80/443，长轮询/WebSocket | 落地脚本文件 | php/java/python | 异常 URL 路径 + 基线外新可执行 |

## 二、不看工具名也能用的五层判据

### 第 1 层：接口
任何「建隧道」的需求都绕不开虚拟网卡。所以：

```bash
ip -br link | grep -E '^(vpn_|wg|tun|tap|utun|Meta|nordlynx|proton)'
ip monitor link | grep -E 'vpn_|wg|tun|tap'    # 常驻告警用这条
```

**关键区分**：自家接口登记进基线；**任何新出现的接口都是事件**（哪怕是 tun0——Docker/OpenVPN/系统更新都可能新建）。

### 第 2 层：配置
配置文件比进程难藏，因为要重启自恢复。用「路径模式 + 内容关键字」双扫：

```bash
find /etc /opt /usr/local /root /home -maxdepth 4 -type f \
  \( -name '*.ovpn' -o -name 'wg*.conf' -o -name 'frpc.*' -o -name 'vpn_*.config' \
     -o -name 'config.json' -o -name 'config.yaml' \) 2>/dev/null \
  | xargs grep -lE 'ServerAddr|Endpoint|server_url|PrivateKey|outbounds|wsSettings|peer' 2>/dev/null | head -20
```

### 第 3 层：进程与 ELF
家族共性：都是 Go 或静态二进制，**字符串里有自己的根域名与协议关键字**：

```bash
for p in /proc/[0-9]*; do exe=$(readlink -f $p/exe 2>/dev/null); [ -r "$exe" ] || continue
  strings -a "$exe" 2>/dev/null | grep -qiE 'wireguard|openvpn|frp|chisel|ngrok|cloudflared|softether|xray|v2ray' && echo "$exe"
done | sort -u
```

### 第 4 层：出站（最普适）
所有隧道 C2 都得有一个「外面」：

- 单目标长寿命连接（`conntrack` 秒数）
- 到一个 IP 的多端口（frp/gost 典型）
- 心跳间隔 CV < 0.25
- 非工作时段稳定小流量

### 第 5 层：DNS（最便宜的强信号）
有些工具藏不了域名：

| 域名模式 | 指向 |
|---|---|
| `*.ngrok.io` / `*.ngrok-free.app` | ngrok 隧道 |
| `*.trycloudflare.com` / `*.argotunnel.com` | cloudflared |
| `*.softether.net` | SoftEther DDNS |
| 短随机子域 + 固定父域 | 自建中转或 DDNS |

内网 DNS 直接黑洞这几类域 + 监控查询日志，成本极低。

## 三、从 SoftEther 推广到任意一户的操作顺序

1. 用本技能 Step 1 / `scan_host_iocs.sh` 拿到接口、进程、配置三类事实
2. 把三层的具体名字换成本文件矩阵里对应行（如 `vpn_*` → `wg*`/`tun*`）
3. 基线文件同样生效：仍只放 sha256 + 接口名 + 对端 IP
4. 取证不变：配置先打包（凭据在里面），再抹
5. 加固不变：出站白名单是唯一一个能一次性覆盖整个家族的扣制手段

## 四、家族通用的加固优先级

1. **出站默认 DROP + 白名单**（一次弄死上面整张表）
2. **新接口告警**（`ip monitor link` 接现有告警）
3. **DNS 黑洞**（上面四个域名家族）
4. **生产机不装任何隧道客户端**，需要就进隔离 VM
5. **auditd** 监 `raw_socket`/`packet_socket` 创建 + `/usr/local`、`/dev/shm` 新建可执行
