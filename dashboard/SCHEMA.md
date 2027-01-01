# Hermes Dashboard — 数据形状定义（SCHEMA）

dashboard 消费一份 JSON（`data/sample-data.json`；静态打开时由生成器同时产出
`data/data.js`，以 `window.HERMES_DASHBOARD_DATA` 注入，避免 file:// 的 fetch 限制）。

所有字段均为**合成演示数据**：IP 取 RFC 5737 文档段（203.0.113.x / 198.51.100.x /
192.0.2.x），主机名 `DEMO-*` 前缀。重新生成：`python3 generate_sample_data.py [--seed N]`。

## 顶层

```jsonc
{
  "meta": {
    "generated_at": "ISO8601+08:00",   // 生成时刻
    "seed": 20260722,                   // 随机种子（可复现）
    "source": "synthetic-demo",         // 恒为合成数据标记
    "safety_note": "…",                // 安全声明
    "window_days": 14                  // 时间线窗口
  },
  "bans": { … },                       // 封禁编排状态
  "intent_timeline": { … },            // 威胁意图分析
  "hunt_findings": [ … ],              // 狩猎发现
  "runs": [ … ],                       // 运行历史
  "pipeline": { … }                    // 封禁编排状态机
}
```

## bans — 封禁列表 + 状态 + 意图

对应 `ip_ban_sync.py` 的 PERMA-BAN 链与同步报告。

```jsonc
"bans": {
  "summary": {
    "total_ips": 30,                  // PERMA-BAN IP 数
    "total_subnets": 8,               // 子网段拦截数
    "new_this_week": 7,               // 本周新增（趋势 📈）
    "aged_candidates": 4,             // 老化候选（>30 天无活跃，cleanup 待处理）
    "residential_suspects": 2,        // 住宅 ISP 疑似误封（铁律：不封）
    "bulletproof": 5                  // Bulletproof 托管（铁律：完整拦截）
  },
  "entries": [{
    "ip": "203.0.113.45",             // 或子网 "198.51.100.7.0/24"
    "kind": "ip" | "subnet",
    "source": "fail2ban|waf|attack_log|ssh_lowfreq|ips_signature|asn_discovery|manual",
    "intent": "recon|brute|exploit|botnet|abuse",   // 5 类意图（封禁写 INTENT 注释）
    "confidence": 0.87,               // 0–1
    "status": "active|aged_candidate|duplicate|whitelisted_suspect",
    "banned_at": "ISO8601",
    "last_seen": "ISO8601",           // 老化验证依据：先查日志再清理
    "country": "DE",
    "asn": "AS12345",
    "residential": false,
    "bulletproof": true
  }]
}
```

## intent_timeline — 威胁意图分析时间线

对应 `intent_analysis.py --json` 的分布 + 画像；points 与脚本
`save_trend_history` 的 `{date, recon, brute, exploit, botnet, abuse}` 同形。

```jsonc
"intent_timeline": {
  "window_days": 14,
  "points": [{ "date": "2026-07-18", "recon": 5, "brute": 3, "exploit": 0, "botnet": 4, "abuse": 2 }],
  "profiles": [{
    "ip": "203.0.113.9",
    "intent": "exploit",
    "intent_label": "🎯 定向攻击",     // 与 intent_lib.py intent_categories 的 label 一致
    "confidence": 0.91,
    "features": ["appFilter×10", "sql×4"],   // 证据特征（规则命中/行为）
    "action": "永久封 + 溯源分析 + 升级监控", // intent_action(base)
    "trend": "0→1 🔴"                       // 趋势标记（定向 0→1）
  }]
}
```

## hunt_findings — 狩猎发现分类视图

对应 `linux-threat-hunter` 报告（高危/中危分级 + 证据标签 + TUNNEL_COUNT 类机器可读输出）。

```jsonc
{
  "id": "H-003",
  "category": "icmp_tunnel|dns_tunnel|c2_beacon|dga|exfil|scan",
  "category_label": "ICMP 隧道",
  "severity": "blocked|review|info",   // ≥100 分已自动封禁 / 60–99 人工复核 / 观察
  "score": 120,                        // 行为评分
  "src": "203.0.113.20",
  "dst": "198.51.100.9:443",
  "host": "DEMO-WEB-01",
  "evidence": ["TUNNEL", "EXFIL"],     // 证据标签（可多标签）
  "metrics": { "cv": 0.11, "entropy": 3.9, "payload_avg": 940, … },  // 按类别而异
  "detected_at": "ISO8601"
}
```

## runs — 运行历史

```jsonc
{
  "id": "R-1007",
  "skill": "ip-ban-enforcement|linux-threat-hunter",
  "mode": "sync|daily|ips|analyze|cleanup|hunt",
  "label": "每周全量同步",
  "started_at": "ISO8601",
  "duration_s": 42,
  "status": "success|partial|failed",
  "summary": "新增 3 IP + 1 子网段",
  "changes": { "added": 4, "removed": 1 }
}
```

## pipeline — 封禁编排状态机

```jsonc
"pipeline": {
  "stages": [{ "state": "detected|triage|intent|banned|observing|cleaned",
               "label": "检测", "desc": "…", "count": 52 }],
  "guards": ["已在 PERMA-BAN → 自动跳过", …]   // 研判铁律（SKILL.md）
}
```