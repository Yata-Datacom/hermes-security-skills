# 包布局、脚本清单与开发注意

## 一、目录结构

```
softether-c2-detection/
  SKILL.md                    四件套 frontmatter + 铁律 + Step 0-7 + 输出模板
  scripts/                    可执行脚本（只依赖 bash / python3 stdlib / tshark）
    scan_host_iocs.sh         主机侧 IOC 扫描 + 评分 + 白名单
    scan_tunnel_family.sh     家族泛化五层事实（不限 SoftEther）
    detect_tunnel_traffic.sh  接口 / 连接 / 路由 / 出站策略
    capture_and_analyze.sh    采集 + 四维分析一体化（自动清理 pcap）
    analyze_traffic_features.py 流量特征四维分析（支持 --json）
    collect_forensics.sh      取证打包（目录 + /proc + 连接 + 防火墙 + MANIFEST）
    parse_client_config.py    vpn_client.config 解析
  knowledge/                  可调配置与规则
    tunnel-family.yaml        11 个隧道家族矩阵
    scoring.yaml              权重与阈值
    baseline-template.conf    基线模板
    auditd-softether.rules    auditd 规则集
  references/                 长篇细节
    protocol-fingerprints.md  指纹速查与可信度阶梯
    traffic-features.md       流量四维：阈值/实测 A/B/可规避面
    response-playbook.md      响应取舍与处置顺序
    tunnel-c2-family.md       家族矩阵人读版
    scoring-and-coverage.md   本文档的兄弟：权重/阈值/基线
    pack-layout-and-scripts.md 本文件
```

## 二、部署位置

| 文件 | 目标位置 |
|---|---|
| 整个技能目录 | `~/.hermes/skills/devops/softether-c2-detection/` |
| `knowledge/baseline-template.conf` | `~/.config/softether-baseline.conf`（chmod 600） |
| `knowledge/auditd-softether.rules` | `/etc/audit/rules.d/90-softether.rules` → `augenrules --load` |

## 三、开发注意（踩过的坑）

1. **同类去重**：评分必须按类别封顶，否则进程数 × 单元数会把总分顶爆。
2. **基线键名映射**：模板写 `ALLOW_BIN_SHA256`，脚本内部变量是 `ALLOW_BIN`，加载后必须映射，否则白名单静默失效。
3. **证据要带路径**：进程命中的证据若只写 PID，路径白名单永远匹配不上。
4. **解析器别把类型当键**：SoftEther 行格式是 `<类型> <键> <值>`，且 `{` 独占一行、字段名是 `HubName`。
5. **流量分析必须双向聚合**：单向下行统计拿不到对称度这个最稳判据。
6. **小包必须过滤纯 ACK**：`tcp.len > 0` 才算心跳小包，否则大文件下载会被误判成隧道。
7. **握手层有时效窗口**：抓包开始时连接已建立就抓不到 ClientHello，结论里要写明这一点。
8. **全量扫描慢**：开发迭代用 `--quick`，真查案才跑全量。

## 四、关联技能

| 技能 | 关系 |
|---|---|
| `linux-threat-hunter` | 通用隧道/C2 评分引擎，先用它发现可疑外联 |
| `emergency-response` | 入侵排查总流程，本技能是其专项分支 |
| `ip-ban-enforcement` | 封禁执行（ipset / fail2ban） |
| `security-audit` | 日常巡检，可纳入 Step 7 的 auditd 与接口告警 |
| `softether-ssl-l2-vpn` | 攻击面镜像：部署侧 vs 检测侧 |
