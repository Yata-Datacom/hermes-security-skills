<div align="center">

![CI](https://github.com/Yata-Datacom/hermes-security-skills/actions/workflows/ci.yml/badge.svg)

# 安全运营技能包

**三个可直接装载的 AI Agent 技能：IP 封禁编排与攻击意图分析、Linux 威胁狩猎（ICMP/DNS 隧道、C2 信标、DGA 域名）、SoftEther 类隧道 C2 排查取证与防御。**

<sub>[**English**](README.md) · [**简体中文**](README.zh-CN.md)</sub>

<img src="https://img.shields.io/badge/License-MIT-8FBCBB?style=flat-square" alt="MIT" />
<img src="https://img.shields.io/badge/Python-3.9%2B-8FBCBB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+" />
<img src="https://img.shields.io/badge/Platform-Linux-88C0D0?style=flat-square&logo=linux&logoColor=white" alt="Linux" />

</div>

四个技能，每个都是自包含的技能包（`SKILL.md` + `scripts/` + `knowledge/` + `references/`），AI Agent 可直接装载。三个安全技能均为生产环境使用过的版本，已做通用化与脱敏处理；`k8s-triage` 是运维排障 triage 技能包（非安全检测）。

| 技能 | 定位 | 核心能力 |
|---|---|---|
| [`ip-ban-enforcement`](./ip-ban-enforcement) | 攻击来源研判与封禁执行 | 六合一封禁引擎（全量同步 / 每日增量 / IPS 签名检测 / 数据分析 / 状态趋势 / 自动维护）；**威胁意图分析引擎**（4 维特征 → 5 类意图 + 置信度，双出口：封禁实时打标 + 每日攻击者画像）；ASN 动态发现与网段级拦截；住宅 ISP 误封豁免；GeoIP 缓存；老化验证 |
| [`linux-threat-hunter`](./linux-threat-hunter) | Linux 高级威胁狩猎 | 不信厂商告警，只信原始包长与行为特征：ICMP 隧道 / DNS 隧道 / C2 信标（间隔变异系数）/ DGA 域名（四维评分）/ 异常外联；行为评分器；自动封堵（本机 + 转发双链，定时解封）；案例库自学习 |
| [`softether-c2-detection`](./softether-c2-detection) | 隧道类 C2 排查与防御（SoftEther 完整案例） | 三层交叉定性 —— 主机侧（文件 / 进程 / ELF 特征串）→ 网络侧（`vpn_*` 接口、路由、出站策略）→ 协议侧（证书 CN vs SNI、ALPN）—— 配合 IOC 扫描给出评分结论；六维度误报基线，把自家合法 VPN 与后门分开；`vpn_client.config` 取证（端点 / Hub / 账号）；流量四维特征（上下行对称度、包长分布、心跳 IA-CV、握手层）带实测 A/B 校准；主机与网络 IOC 扫描、取证保全、处置手册与加固（出站白名单、auditd、新接口告警、DNS 黑洞） |
| [`k8s-triage`](./k8s-triage) | K8s 排障 triage（运维排障，**非**安全检测） | 解析粘贴的 `kubectl get/describe/events` 文本为结构化 JSON（按列名解析、缺段提示补喂）；规则引擎（`knowledge/rules.yaml`）覆盖 5 个高频场景 —— Pod Pending、CrashLoopBackOff/OOMKilled、ImagePullBackOff、Service 无 Endpoints、PVC 挂载失败 —— 结论必须引用 evidence；严格只读：不连集群、不需要 kubeconfig |

## SecOps 控制台

静态、免构建的控制台，用**合成演示数据**可视化三个技能（[`dashboard/`](./dashboard)，数据口径见 [`dashboard/SCHEMA.md`](./dashboard/SCHEMA.md)）。无后端、无依赖，任意静态服务器即可打开：

```bash
cd dashboard
python3 -m http.server 8080   # 打开 http://localhost:8080/
```

屏幕上所有数据均为合成（RFC 5737 文档段 IP、`DEMO-*` 主机名），不连接真实日志、防火墙或网络。四个视图：

<table>
  <tr>
    <td><img src="docs/screenshots/hermes-visual-overview.png" alt="总览：封禁 KPI、意图分布、来源 TOP 国家、PERMA-BAN 列表" width="48%"/></td>
    <td><img src="docs/screenshots/hermes-visual-intent.png" alt="意图分析：意图时间线与攻击者画像" width="48%"/></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/hermes-visual-hunt.png" alt="狩猎发现：ICMP/DNS 隧道、C2 心跳、DGA 域名等检出" width="48%"/></td>
    <td><img src="docs/screenshots/hermes-visual-pipeline.png" alt="封禁编排：检测、研判、意图、执行、观察、清理流水线" width="48%"/></td>
  </tr>
</table>

## 设计取向

- **只信原始证据** —— 不信防火墙厂商告警，只信抓包长度、字节比与日志原文
- **只降级，不失败** —— `tshark` 缺则退 `tcpdump`；`ipset` 缺则退纯 `iptables`；`pyyaml` 缺则回退内置规则
- **默认预演** —— 破坏性操作（封禁删除、规则清理）需显式参数才写入
- **配置优先** —— 规则、阈值、签名、网段全部外置为 YAML，编辑即生效，不用改代码
- **代码自带兜底** —— 配置缺失也能跑，因为缺省值内联在代码里

## 装载

两个目录都是标准技能包结构：

```bash
# 以 Hermes Agent 为例：放进技能目录
cp -r ip-ban-enforcement linux-threat-hunter softether-c2-detection k8s-triage ~/.hermes/skills/
```

或直接取 [Releases](../../releases) 里打包好的 zip。

每个技能带两份内容一致的文档：`SKILL.md`（中文）与 `SKILL.en.md`（英文），按需取用；运行时按约定加载 `SKILL.md`。

**无需手工改配置就能跑** —— 每个配置文件都会回退到内置缺省（`pyyaml` 缺失也会回退）。下面三处都属于**可选**调整：

| 配置 | 是否必须 | 说明 |
|---|---|---|
| WAF 数据库 / 访问日志路径<br>`ip-ban-enforcement/knowledge/thresholds.yaml` | **不必手填** | 缺省是通用路径（`/var/lib/waf/`、`/var/log/nginx/access.log`）。实际的库文件与日志在哪，**交给你的 AI Agent 现场探测**即可 —— 它有 shell 权限，可直接反查进程、面板安装目录与配置文件，比手抄更准 |
| 恶意网段列表<br>`ip-ban-enforcement/knowledge/subnets.yaml` | **无需预置** | 这是**自增长列表**：命中即写入、老化自动回收。起手留空也能跑，不需要拷贝别人的情报 |
| 行为评分权重与阈值<br>`linux-threat-hunter/knowledge/rules.yaml` | 仅作**参考** | 仓库里带的是作者环境调出来的**参考值 —— 仅供参考**。你的流量基线不同，应按自己的环境重新校准 |

> 装上去就能开始用，配置是「用着用着按需调」，不是「装之前必须先填表」。

## 作为 MCP 服务器使用（可选）

这三个技能同时打包成一个 MCP 服务器，Claude Desktop、Cursor、Windsurf、Hermes 或你自己的 agent 可以直接以工具形式调用，不必手工粘贴 markdown：

```jsonc
{
  "mcpServers": {
    "hermes-sec": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Yata-Datacom/hermes-security-skills", "hermes-sec-mcp"]
    }
  }
}
```

| 能做 | 工具 |
|---|---|
| 读口径与知识库 | `list_skills`、`get_skill`、`search`、`read_file` |
| 跑检测脚本 | `list_scripts`（先看 `needs_root` / `writes` / `posix_only`）、`run_script` |

默认只读：任何会改动宿主机的动作（`iptables -A/-I/-D`、`ipset add`、`systemctl stop`、`crontab -`、`rm -rf`、`auto_block.sh` …）都会被拒绝，除非服务以 `--allow-write` 启动**且**调用方传 `confirm=true`。长报告截断到 12 000 字符并落盘 `~/.cache/hermes-sec-mcp/`。

细节、安全模型与 CLI：**[mcp/README.zh-CN.md](mcp/README.zh-CN.md)**。不需要就不用管它 —— 技能本体是纯 markdown + shell，单独也能用。

## 依赖

- `python3`（以标准库为主）+ 可选 `pyyaml`
- 抓包：`tcpdump`（必需）/ `tshark`（可选，字段更完整）
- 封堵：`ipset`（可选）/ `iptables`
- 归属查询：系统 `whois`、`ip-api.com`（批量 GeoIP）
- 取证：`strings`（可选，缺失时退 `grep -a`）/ `sha256sum`

## 声明

- 本仓库为**防御性**安全工具：用于分析针对自己服务器的攻击、执行封禁、检测隐蔽信道。请仅在你有权管理的系统上使用。
- 仓库内所有 IP、网段、路径、时区示例均为占位或文档地址（RFC 5737 / 私有段），不含任何真实环境数据。
- MIT License.
