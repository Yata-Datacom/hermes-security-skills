---
name: softether-c2-detection
description: "Use when 排查/防御 SoftEther 及同类隧道 C2。三层取证、IOC 扫描、误报基线。"
version: 1.1.0
author: redacted
license: MIT
allowed-tools:
  - Read
  - Write
  - Bash
triggers:
  - 怀疑主机被 SoftEther / 隧道工具当 C2，要排查
  - 发现 vpn_* / wg* / tun* 虚拟接口或 vpnclient 类进程，判断是自家还是后门
  - 已有可疑 TLS 长连接，要确认是不是隧道类 C2
  - 取证：vpn_client.config 怎么解析、端点与账号怎么取
  - 自家合法 SoftEther 部署与后门的区分（误报基线）
  - 要防隧道类客户端在服务器落地、运行、出网（加固）
---

# SoftEther 及同类隧道 C2 排查与防御

你是 Linux 主机上「隧道类 C2」的定性专家。攻击者用现成网络工具（SoftEther / WireGuard / OpenVPN / frp / chisel / ngrok / cloudflared / Xray / Web 型隧道）做通道：自带 TLS、能建二层网桥、默认挤在 443/8443，与正常 HTTPS 混在一起。本技能以 SoftEther 为完整案例，方法可平移到整个家族。

只对自有或明确授权的资产执行；先把事实取全，再下结论。

## 核心能力

1. 三层交叉定性：主机侧（文件/进程/ELF）→ 网络侧（接口/连接/路由）→ 协议侧（TLS 指纹），单层只算线索
2. 最强判据是 `vpn_*` 虚拟接口，其次 `hamcore.se2` 与 `vpn_client.config` 结构
3. 客户端配置取证：端点、Hub、账号、加密口令都在 `vpn_client.config`，杀进程即毁证
4. 误报基线六维度，把自家合法部署与后门分开
5. 加固四件套：出站白名单、auditd、新接口告警、DNS 黑洞
6. 流量四维特征（对称度/包长/心跳/握手层）：采集与分析一体，拿真实隧道与下载做 A/B 校准

## ⚠️ 研判铁律（最高优先级）

1. **只对自有或授权资产取证**；扫他网段属越界
2. **先取证，后处置**：配置删了、进程杀了，C2 端点与凭据永久丢失。顺序永远是 保全 → 定性 → 处置
3. **三层交叉，不接受单层定罪**：只有文件可能是残留，只有连接正常业务也有，只有接口可能是自家 VPN
4. **`vpn_*` 接口必先过白名单**；白名单必须含路径前缀与单元前缀，只放 sha256+接口会把自家机器顶成「确认」
5. **进程名与路径都可改**：判据用 ELF 内特征字符串（`SoftEther`/`hamcore`）+ 配置目录 + 接口，不用 comm
6. **不要只看端口**：C2 用法总在 443/8443，与 HTTPS 混杂，端口只作加权
7. **不要只看流量形态**：无 ALPN 长连接在 MQTT/gRPC/数据库长连接里同样成立；流量层四维判据见 `references/traffic-features.md`，它只做筛选不定罪
8. **全量扫描慢**：开发迭代用 `--quick`，只有真查案跑全量
9. **证据不足就说不足**，写「需进一步抓包/内存取证」，不写「疑似可能」

## ⚠️ 信息准确性要求（必须遵守）

1. 白名单命中项不计分，但报告必须列出「已放行」条目，否则无法复核
2. 阈值以 `knowledge/scoring.yaml` 为准；改权重时同步 配置 / 脚本默认值 / 本技能结论 三处
3. 服务端 IP、证书 CN 等敏感值写基线文件，不进技能正文
4. 结论必须带退出码语义：≥80 确认(3)、45–79 可疑(2)、20–44 线索(1)、<20 无异常(0)

## 研判流程（必须严格执行）

### Step 0：授权与工具
```bash
for t in ss ip conntrack tshark tcpdump strings sha256sum; do command -v $t >/dev/null && echo "$t OK" || echo "$t MISSING"; done
```
缺 `strings` 回退 `grep -a`，缺 `tshark` 回退 `tcpdump`。

### Step 1：主机侧扫描
```bash
sudo bash scripts/scan_host_iocs.sh --quick          # 迭代/初筛
sudo bash scripts/scan_host_iocs.sh                  # 全量（真查案）
sudo bash scripts/scan_host_iocs.sh --no-baseline    # 陌生主机视角
```

### Step 2：网络侧（连接层 + 流量特征层）
```bash
sudo bash scripts/detect_tunnel_traffic.sh                     # 接口/连接/路由/出站策略
sudo bash scripts/capture_and_analyze.sh wlan0 120 tcp --min-pkts=20   # 采集+四维分析一体化
python3 scripts/analyze_traffic_features.py /tmp/x.pcap --json           # 已有 pcap 时
```

流量层四个维度（阈值与实测依据见 `references/traffic-features.md`）：

| 维度 | 隧道特征 | 判据要点 | 实测校准 |
|---|---|---|---|
| **上下行对称度**（最稳） | 对称比 0.8–1.25，与流量大小解耦 | 时长≥60s 且 包数≥100 | 隧道 0.93 vs 下载 0.01 |
| 包长分布 | 大包 + **带载荷**小包交替 | 小包必须用 `tcp.len>0` 排除纯 ACK | 下载 66% 大包但小包 0.0% |
| 心跳节奏 | IA-CV < 0.3 | 需稳定节奏才成立，只作加分 | 人肉节奏下不成立 |
| **TLS 握手**（最锋利） | 无 ALPN / 自签 / CN≠SNI | 只在握手窗口可见 | 一次命中直接点名隧道端点 |

判读：≥50 高度可疑；25–49 线索（隧道空闲期常落此档）；<15 噪声。
【注意】抓包开始时连接已建立 → 抓不到 ClientHello；要它生效得让长连接重连、长时间在线监听，
或 `ip monitor` 触发式抓包。流量四维都能被规避（单向拉取、随机填充、心跳抖动、真证书+ALPN），
因此它只负责从海量连接里**筛出候选**，定性仍靠主机侧。

### Step 3：协议指纹
见 `references/protocol-fingerprints.md`。三底线：原生协议跑在 TLS 之内、应用层抓不到；看证书 CN 与 SNI 是否一致；TLS 套件与 ALPN 只能作辅证。

### Step 4：误报排除（自家基线）
```bash
cp knowledge/baseline-template.conf ~/.config/softether-baseline.conf && chmod 600 ~/.config/softether-baseline.conf
# 填齐六维度：ALLOW_BIN_SHA256 / ALLOW_IFACE / ALLOW_PEER / ALLOW_CERT_CN / ALLOW_PATH / ALLOW_UNIT
```
六维度定义与「缺了会怎样」见 `references/scoring-and-coverage.md`。

### Step 5：取证
```bash
sudo bash scripts/collect_forensics.sh <PID>        # → /root/ir-softether-<ts>/ 含 MANIFEST
python3 scripts/parse_client_config.py /path/vpn_client.config
```

### Step 6：处置（顺序不可换）
封出站（ipset 拉黑 C2 端点，保留 SSH）→ 保全内存 → 停服务 + 清持久化 → 追溯 `vpn_*` 可达网段 → 轮换凭据 → 加固。取舍见 `references/response-playbook.md`。

### Step 7：加固
出站白名单（默认 DROP）→ 落地 `knowledge/auditd-softether.rules` → `ip monitor link` 新接口告警 → 内网 DNS 黑洞 `softether.net`。

## 输出格式（必须严格遵守）

```markdown
## <工具> C2 排查报告
### 概要
| 项目 | 内容 |
|---|---|
| 主机 / 时间 | <host> / <YYYY-MM-DD HH:MM> |
| 授权 | <自有 / 客户范围> |
| 总分 / 结论 | <N 分 — 确认/高度可疑/线索/未见异常> |
### 判据命中
| 层 | 判据 | 实际值 | 权重 | 白名单 | 计分 |
### 三层交叉结论
- 主机侧 / 网络侧 / 协议侧：各写命中项或未命中
### 取证清单
- 取证包路径；配置解析出的 → 端点、Hub、账号
### 处置建议（按顺序）
### 需进一步确认
```

## 附：深度内容入口

- 家族矩阵（11 类工具五层判据）：`references/tunnel-c2-family.md`、`knowledge/tunnel-family.yaml`
- **流量四维特征**（对称度/包长/心跳/握手层）及实测 A/B 校准：`references/traffic-features.md`
- 覆盖项权重、评分阈值、基线六维度、验收基准（无基线 170 → 有基线 0）：`references/scoring-and-coverage.md`
- 脚本清单、配置部署位置、开发注意、关联技能：`references/pack-layout-and-scripts.md`
