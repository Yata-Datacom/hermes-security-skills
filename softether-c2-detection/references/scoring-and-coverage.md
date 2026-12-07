# 覆盖项权重、评分阈值与误报基线

## 一、主机侧覆盖项与权重（总分上限 150）

| 类别 | 权重 | 覆盖内容 |
|---|---|---|
| 安装目录 | 15 | `/usr/local/softether*`、`/opt/softether`、`/etc/softether`、`~/.softether` |
| 配置/内核文件 | 20 | `vpn_client.config`、`vpn_server.config`、`hamcore.se2` |
| 日志目录 | 10 | `client_log/`、`packet_log/` |
| 进程 | 20 | comm / exe 路径 / cmdline 三查 |
| ELF 特征 | 25 | 二进制内 `SoftEther` / `hamcore.se2` 字符串 |
| 持久化 | 20 | systemd 单元、cron、rc.local、ld.so.preload、bashrc |
| vpn_* 虚拟接口 | 30 | 最强单点判据 |
| 监听端口 | 10 | 992 / 5555 / 1194 / 8443 / 34710 |

**同类只计一次最高分**：两个进程、八个 systemd 单元不能各算一次（早期版本因此算出 425 分，淹没信号）。

## 二、阈值与退出码

| 总分 | 结论 | 退出码 | 动作 |
|---|---|---|---|
| ≥ 80 | 确认 | 3 | 立即取证 + 处置 |
| 45–79 | 高度可疑 | 2 | 先取证再决定 |
| 20–44 | 线索 | 1 | 记录 + 加强监控 |
| < 20 | 未见异常 | 0 | —— |

流量层单独一套区间（0–100）：≥50 高度可疑、25–49 线索、<15 噪声。两套不混算。

## 三、误报基线六维度

白名单文件：`~/.config/softether-baseline.conf`（模板 `knowledge/baseline-template.conf`）。

| 维度 | 作用 | 缺了会怎样 |
|---|---|---|
| `ALLOW_BIN_SHA256` | 二进制哈希 | 自家客户端被 ELF/进程项命中 |
| `ALLOW_IFACE` | 虚拟接口名 | `vpn_tun0` 直接 +30 判「确认」 |
| `ALLOW_PEER` | 自家服务端 IP | 「到境外 443 长连接」被计可疑 |
| `ALLOW_CERT_CN` | 自家证书 CN | 自建证书被当自签异常 |
| `ALLOW_PATH` | 安装/配置路径前缀 | 配置、日志、目录项继续计分 |
| `ALLOW_UNIT` | systemd 单元名前缀 | 八个守护单元各 +20 |

**白名单自身是风险点**：后门若复用自家二进制与接口名就会被放行。所以只放 sha256 + 对端 IP + 精确路径，禁止「接口名像 vpn_ 就放行」。

## 四、验收基准（实测环境）

| 场景 | 结果 |
|---|---|
| 无基线扫描（陌生主机视角） | 22 条 / 9 类 → 170 分 → 确认（退出码 3） |
| 有基线扫描（自家主机视角） | 0 条 / 22 项白名单放行 → 0 分 → 未见异常（退出码 0） |
| 配置解析（真实 vpn_client.config） | 端点、Hub、账号、口令哈希、CheckServerCert=false 全部提取成功 |
| 取证演练 | 15 MB / 7 文件 / MANIFEST 覆盖 6 个文件 |

同一台机器两个结论，是「检测有效 + 误报可控」的判据。

## 五、改权重时改三处

`knowledge/scoring.yaml`（配置）→ `scripts/scan_host_iocs.sh` 内 `hit` 调用的权重（脚本默认值）→ 本文表格。三处不一致时以 `knowledge/scoring.yaml` 为准，但必须同步，否则别人按文档复现会得到不同结果。
