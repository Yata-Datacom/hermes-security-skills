# hermes-sec-mcp

[English](README.md) | **中文**

把本仓库的三个技能 —— **[ip-ban-enforcement](../ip-ban-enforcement)**、**[linux-threat-hunter](../linux-threat-hunter)**、**[softether-c2-detection](../softether-c2-detection)** —— 提供给任何 MCP 客户端（Claude Desktop、Cursor、Windsurf、Hermes，或你自己写的 agent）。

技能本体仍是 markdown + shell 脚本。这个包只加了一层**发现层**：遍历仓库，把每个技能的文档变成 MCP resource，把每个脚本变成受管控的 tool。**不复制任何内容**，仓库始终是唯一真相源 —— 改完脚本重启服务即可生效。

```
MCP 客户端 ──stdio──> hermes-sec-mcp ──> <repo>/<skill>/{SKILL.md, scripts/, knowledge/, references/}
```

## 安装与挂载

**从 git 直接装，免 clone（推荐）。** `uvx` 会构建 wheel，三个技能已打包进去：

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

**从本地 clone 跑**（改技能时用这个）：

```jsonc
{
  "mcpServers": {
    "hermes-sec": {
      "command": "uv",
      "args": ["run", "--with", "mcp>=2", "python", "-m", "hermes_sec_mcp", "--root", "/path/to/hermes-security-skills"],
      "env": { "PYTHONPATH": "/path/to/hermes-security-skills/mcp/src" }
    }
  }
}
```

Windows 上可以跑「分析侧」（解析配置、特征打分、文档检索）。shell 排障脚本会被拒绝，返回结构化的 `blocked` 而不是报错栈 —— 这类脚本请在 Linux 目标机上跑，或在那台机器上用 `--transport http` 起服务（默认只绑 `127.0.0.1`）。

CLI：

```bash
hermes-sec-mcp                                     # 自动探测仓库，stdio
hermes-sec-mcp --root .                            # 显式指定仓库
hermes-sec-mcp --allow-write                       # 放行改动宿主机的脚本（见下）
hermes-sec-mcp --transport http --port 8321        # streamable HTTP，仅本地监听
```

根目录解析顺序：`--root` → `$HERMES_SEC_SKILLS_ROOT` → wheel 内置技能 → 所在的 git checkout → `~/.hermes/skills`。

## 工具

| 工具 | 返回 | 说明 |
|---|---|---|
| `list_skills()` | JSON：技能、描述、脚本、knowledge、references | 最廉价的发现，先调这个 |
| `get_skill(skill, lang)` | `SKILL.md`（或 `SKILL.en.md`） | **判断口径与流程都在这里，不在工具里** |
| `list_scripts(skill)` | 每个脚本的 JSON：`needs_root`、`writes`、`posix_only`、`runs_here` | 跑之前先看 |
| `run_script(skill, script, args, confirm)` | JSON：`exit_code`、`output`（截断）、`blocked` 原因 | 受管控，见下 |
| `search(query, skill?, limit)` | `file:line: 内容` 命中 | 只搜文档，不搜脚本 |
| `read_file(skill, path)` | 原始文本 | 防目录穿越 |

## 资源

| URI | 内容 |
|---|---|
| `skill://index` | 全部技能及其文档/配置文件 |
| `skill://{skill}/{path}` | 该技能下任意文档，如 `skill://softether-c2-detection/knowledge/scoring.yaml` |

Resource 天生只读 —— agent 可以把评分口径、隧道家族表、auditd 规则直接拉进上下文，不消耗任何 tool 调用。

## 安全模型

MCP 规范本身没有审批层，所以这里自建一层：

1. **默认只读。** 命中 `iptables -A/-I/-D`、`ipset add`、`nft add`、`systemctl stop|disable|restart`、`crontab -`、`INSERT/UPDATE/DELETE`、`rm -rf`，或在名单里的（`auto_block.sh`、`ip_ban_sync*.py`、`setup_cron.py` …）一律判定为**改动宿主机**并拒绝。
2. **写操作要两把钥匙。** 启动时加 `--allow-write`，**且**调用时传 `confirm=true`。只给一把照样拒绝。
3. **拒绝结果是数据，不是异常**：`{"blocked": "host-modifying script", "to_run": "…"}`，模型会去解释而不是反复重试。
4. **平台与权限前置声明**：Windows 上的 `.sh` → `blocked: requires POSIX shell`；非 root 跑 root-only 脚本 → `blocked: needs root`（除非 `confirm=true`）。
5. **拒绝目录穿越**：`run_script`、`read_file`、resource 均拦截 `..`、绝对路径、盘符。
6. **输出预算**：工具输出上限 12 000 字符，超出部分写入 `~/.cache/hermes-sec-mcp/*.txt` 并返回路径，长报告不会撑爆上下文。
7. **默认 stdio** —— 不开监听端口、没有网络面。`--transport http` 只绑 `127.0.0.1`。

## 它不做什么

- **不做远程执行。** 服务在装它的那台机器上跑脚本，不是对你的机器群开 RPC；要那样做是另一个（风险高得多的）决定。
- **不做有状态战役跟踪。** 封禁状态、`learn.py` 案例库、基线文件仍在目标机上 —— 那些技能继续按技能用。
- **暂不提供 prompts。** `SKILL.md` 以 resource/tool 形式暴露，任何客户端都能读，不依赖 prompt 能力。

## 目录结构

```
pyproject.toml                     # wheel 打包三个技能目录
mcp/
├── src/hermes_sec_mcp/
│   ├── repo.py                    # 发现层 + 管控（不 import MCP，可单测）
│   ├── server.py                  # tools + resources
│   └── __main__.py                # CLI
├── tests/test_smoke.py            # 对本仓库跑真实 stdio 会话
├── mcp.json.example
└── README.md                      # 英文版
```

冒烟测试：

```bash
uv run --with mcp>=2 --with pytest pytest mcp/tests -q
```

## 踩坑记录（实测）

环境：`mcp` 2.3.0 / Python 3.12，Windows 做客户端、Linux 做目标机。

- **多段 resource 模板必须用 `{+path}`。** 写成 `skill://{skill}/{path}` 时，`skill://x/knowledge/scoring.yaml` **永远匹配不上** —— 普通 `{path}` 变量不能跨 `/`。改成 `skill://{skill}/{+path}`（保留展开）后，参数才会是 `knowledge/scoring.yaml`。
- **SDK 新版属性是蛇形命名。** 当前 `mcp` 里是 `InitializeResult.server_info`、`ResourceTemplate.uri_template`、`ListResourceTemplatesResult.resource_templates`、`CallToolResult.is_error`；网上很多示例还写驼峰（`serverInfo` / `uriTemplate` / `isError`）。写测试时用 `getattr(x, "is_error", True)` 这类降级写法，小版本升级就不会炸。
- **`uvx --from git+https://…` 在 GitHub 不通的网络里要走代理。** 代理变量要设在 `uvx` 进程环境上（只设 shell 里不够）。`uv` 按 commit SHA 缓存构建产物：首次 clone+构建约 30 秒，之后启动是秒开。
- **Windows 下给子进程传原生路径。** 从 Git-Bash 启动服务时 `$PWD` 是 `/c/Users/...`，原生 `python.exe` 打不开，需先 `cygpath -m` 转成 `C:/...`。
- **stdout 就是线协议。** 任何多余的 `print()` 都会污染 JSON-RPC 流，日志一律走 `stderr`（所以启动行长这样：`[hermes-sec-mcp 0.1.0] root=…`）。
- **`uv build` 照单全收磁盘上的东西。** 开发时跑过技能脚本会遗留 `scripts/__pycache__/` 一起打进 wheel；`.gitignore` 已覆盖 `__pycache__/` 与 `*.pyc`，发版前顺手清一下。
