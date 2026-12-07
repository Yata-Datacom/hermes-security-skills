# softether-c2-detection v1.1.0

**定位**：SoftEther（及同类隧道 C2）的排查、取证、防御技能。与 `softether-ssl-l2-vpn` 互为镜像——那份讲怎么藏，这份讲怎么揪。

## 标准结构（alert-analyzer 口径）

```
SKILL.md                     frontmatter 四件套(name/description/allowed-tools/triggers) + 8 条铁律 + Step 0-7 + 输出模板
scripts/                     5 个自包含脚本，只依赖 bash / python3 stdlib
knowledge/                   4 份可调配置（YAML/conf/rules）
references/                  3 份长篇细节（人读）
```

## 安装

```bash
cp -r softether-c2-detection ~/.hermes/skills/devops/
chmod +x ~/.hermes/skills/devops/softether-c2-detection/scripts/*.sh
```

## 用法

```bash
cd ~/.hermes/skills/devops/softether-c2-detection
sudo bash scripts/scan_host_iocs.sh            # 主机侧（评分）
sudo bash scripts/scan_tunnel_family.sh        # 家族泛化五层事实
sudo bash scripts/detect_tunnel_traffic.sh     # 网络侧
sudo bash scripts/collect_forensics.sh <PID>   # 取证（先保全后处置）
python3 scripts/parse_client_config.py <vpn_client.config>
```

## 实测结果（2026-11-10，实验机 Fedora 44）

| 用例 | 结果 |
|---|---|
| 语法检查 | 5 个脚本全部通过（bash -n / py_compile） |
| 无基线扫描（陌生主机视角） | 命中 23 条 / 9 类，**170 分 → 确认** |
| 有基线扫描（自家主机视角） | 白名单放行 19-22 项，**0 分 → 未见异常** |
| 配置解析（真实 vpn_client.config） | 端点 `cdn.example.com:8443` / Hub `L2` / 账号 `<account>` / CheckServerCert=false |
| 家族泛化扫描 | 正确识别 vpn_tun0 + 自家客户端，无噪声 |

**关键验收**：同一台机器，无基线判「确认」、有基线判「未见异常」——说明检测有效且误报可控。

## 与其它技能的关系

- `linux-threat-hunter`：通用评分引擎，先用它发现可疑外联，再用本技能定性
- `emergency-response`：入侵排查总流程，本技能是其中一个专项分支
- `ip-ban-enforcement`：封禁执行
- `softether-ssl-l2-vpn`：攻击面镜像（部署侧）
