#!/usr/bin/env python3
"""
generate_sample_data.py — Hermes 可视化 dashboard 合成数据生成器。

⚠️ 安全说明：本脚本只产出【合成演示数据】，绝不读取真实日志、绝不触碰
真实网络或防火墙。所有 IP 均取自文档保留段（RFC 5737）：
  203.0.113.0/24 (TEST-NET-3)、198.51.100.0/24 (TEST-NET-2)、192.0.2.0/24 (TEST-NET-1)
主机名一律 DEMO-* 前缀。生成的 JSON 形状定义见同目录 SCHEMA.md。

用法：
  python3 generate_sample_data.py            # 写 data/sample-data.json + data/data.js
  python3 generate_sample_data.py --seed 42 # 换随机种子

dashboard 消费方式：
  - 静态打开 index.html 时读 data/data.js（window.HERMES_DASHBOARD_DATA）
  - 经 http.server 访问时可改读 data/sample-data.json（app.js 自动降级）
"""

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_JSON = HERE / "data" / "sample-data.json"
OUT_JS = HERE / "data" / "data.js"

TZ = timezone(timedelta(hours=8))  # 与技能脚本一致：UTC+8

INTENTS = ["recon", "brute", "exploit", "botnet", "abuse"]
INTENT_LABELS = {
    "recon": "侦察扫描",
    "brute": "暴力破解",
    "exploit": "定向攻击",
    "botnet": "僵尸网络",
    "abuse": "爬虫/CC滥用",
}
INTENT_ACTIONS = {
    "recon": "封禁观察（30天老化自动清理）",
    "brute": "长封 + fail2ban 联动",
    "exploit": "永久封 + 溯源分析 + 升级监控",
    "botnet": "子网段/ASN 级拦截",
    "abuse": "短封即可（CC 规则已限速）",
}
BAN_SOURCES = ["fail2ban", "waf", "attack_log", "ssh_lowfreq", "ips_signature", "asn_discovery", "manual"]
HUNT_CATEGORIES = ["icmp_tunnel", "dns_tunnel", "c2_beacon", "dga", "exfil", "scan"]
CATEGORIES_LABEL = {
    "icmp_tunnel": "ICMP 隧道",
    "dns_tunnel": "DNS 隧道",
    "c2_beacon": "C2 心跳",
    "dga": "DGA 域名",
    "exfil": "异常外联",
    "scan": "扫描/爆破外联",
}
DEMO_HOSTS = ["DEMO-WEB-01", "DEMO-WEB-02", "DEMO-DB-01", "DEMO-BASTION-01", "DEMO-CI-01"]
EVIDENCE_TAGS = ["TUNNEL", "EXFIL", "C2_KEEPALIVE", "SCAN", "DGA", "BEACON"]


def doc_ip(rng: random.Random, third: int = 113) -> str:
    """RFC 5737 文档段 IP，绝不指向真实主机。"""
    return f"203.0.{third}.{rng.randint(2, 250)}"


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S+08:00")


def gen_bans(rng: random.Random, now: datetime) -> dict:
    entries = []
    for i in range(38):
        ip = doc_ip(rng)
        subnet = None
        if rng.random() < 0.22:  # 部分为子网段拦截
            subnet = f"198.51.100.{rng.randint(2, 40)}.0/24"
        intent = rng.choices(INTENTS, weights=[30, 25, 12, 18, 15])[0]
        status = "active"
        if rng.random() < 0.10:
            status = "aged_candidate"
        elif rng.random() < 0.05:
            status = "duplicate"
        elif rng.random() < 0.04:
            status = "whitelisted_suspect"  # 住宅 ISP 疑似误封
        banned_at = now - timedelta(days=rng.randint(0, 45), hours=rng.randint(0, 23))
        entries.append({
            "ip": subnet or ip,
            "kind": "subnet" if subnet else "ip",
            "source": rng.choice(BAN_SOURCES),
            "intent": intent,
            "confidence": round(rng.uniform(0.35, 0.98), 2),
            "status": status,
            "banned_at": iso(banned_at),
            "last_seen": iso(banned_at + timedelta(days=rng.randint(0, 5))),
            "country": rng.choice(["DE", "RU", "CN", "US", "NL", "IN", "BR", "SG"]),
            "asn": f"AS{rng.randint(1000, 65000)}",
            "residential": status == "whitelisted_suspect",
            "bulletproof": rng.random() < 0.12,
        })
    return {
        "summary": {
            "total_ips": sum(1 for e in entries if e["kind"] == "ip"),
            "total_subnets": sum(1 for e in entries if e["kind"] == "subnet"),
            "new_this_week": sum(1 for e in entries
                                 if datetime.fromisoformat(e["banned_at"]) > now - timedelta(days=7)),
            "aged_candidates": sum(1 for e in entries if e["status"] == "aged_candidate"),
            "residential_suspects": sum(1 for e in entries if e["residential"]),
            "bulletproof": sum(1 for e in entries if e["bulletproof"]),
        },
        "entries": entries,
    }


def gen_intent_timeline(rng: random.Random, now: datetime, window_days: int = 14) -> dict:
    points = []
    base = {k: rng.randint(2, 9) for k in INTENTS}
    for d in range(window_days, -1, -1):
        day = now - timedelta(days=d)
        p = {"date": day.strftime("%Y-%m-%d")}
        for k in INTENTS:
            # 定向攻击在第 3 天前开始爬升 —— 演示「趋势 0→1 🔴」场景
            v = base[k] + rng.randint(-2, 3)
            if k == "exploit" and d <= 3:
                v += (4 - d) * 2
            p[k] = max(0, v)
        points.append(p)
    profiles = []
    for i in range(9):
        intent = rng.choices(INTENTS, weights=[25, 25, 20, 15, 15])[0]
        feats_pool = ["appFilter×10", "sql×4", "dirFilter×27", "ssh_high×3",
                      "uri_narrow_repeat", "tls_junk", "oneWordTrojan×2", "high_freq"]
        profiles.append({
            "ip": doc_ip(rng),
            "intent": intent,
            "intent_label": INTENT_LABELS[intent],
            "confidence": round(rng.uniform(0.4, 0.95), 2),
            "features": rng.sample(feats_pool, k=rng.randint(2, 3)),
            "action": INTENT_ACTIONS[intent],
            "trend": "0→1 ↑" if intent == "exploit" and rng.random() < 0.5 else "—",
        })
    return {"window_days": window_days, "points": points, "profiles": profiles}


def gen_hunt_findings(rng: random.Random, now: datetime) -> list:
    findings = []
    specs = [
        ("icmp_tunnel", "blocked", 120, ["TUNNEL"], {"payload_avg": 940}),
        ("dns_tunnel", "blocked", 105, ["TUNNEL", "EXFIL"], {"resp_max": 1620}),
        ("c2_beacon", "review", 75, ["C2_KEEPALIVE"], {"cv": 0.11, "samples": 18, "interval_avg_s": 60}),
        ("dga", "review", 62, ["DGA"], {"entropy": 3.9, "vowel_ratio": 0.12}),
        ("icmp_tunnel", "review", 68, ["TUNNEL"], {"payload_avg": 410}),
        ("c2_beacon", "blocked", 110, ["C2_KEEPALIVE", "EXFIL"], {"cv": 0.08, "samples": 32, "interval_avg_s": 30}),
        ("exfil", "review", 88, ["EXFIL"], {"up_down_ratio": 2.3, "up_bytes": 184320}),
        ("dga", "info", 45, ["DGA"], {"entropy": 3.2, "vowel_ratio": 0.22}),
        ("scan", "info", 30, ["SCAN"], {"sensitive_ports": 5}),
        ("dns_tunnel", "review", 72, ["TUNNEL"], {"resp_max": 1480}),
    ]
    for i, (cat, sev, score, tags, metrics) in enumerate(specs, 1):
        findings.append({
            "id": f"H-{i:03d}",
            "category": cat,
            "category_label": CATEGORIES_LABEL[cat],
            "severity": sev,  # blocked=已自动封禁 | review=人工复核 | info=观察
            "score": score,
            "src": doc_ip(rng),
            "dst": f"198.51.100.{rng.randint(2, 60)}:{rng.choice([443, 53, 80, 8443, 22])}",
            "host": rng.choice(DEMO_HOSTS),
            "evidence": tags,
            "metrics": metrics,
            "detected_at": iso(now - timedelta(hours=rng.randint(1, 96))),
        })
    return sorted(findings, key=lambda f: f["detected_at"], reverse=True)


def gen_runs(rng: random.Random, now: datetime) -> list:
    modes = [
        ("ip-ban-enforcement", "sync", "每周全量同步"),
        ("ip-ban-enforcement", "daily", "每日攻击增量"),
        ("ip-ban-enforcement", "ips", "IPS 签名检测"),
        ("ip-ban-enforcement", "analyze", "一键分析"),
        ("ip-ban-enforcement", "cleanup", "自动维护"),
        ("linux-threat-hunter", "hunt", "全自动狩猎"),
    ]
    runs = []
    for i in range(14):
        skill, mode, label = rng.choice(modes)
        started = now - timedelta(days=rng.randint(0, 7), hours=rng.randint(0, 23))
        status = "success" if rng.random() < 0.85 else ("partial" if rng.random() < 0.7 else "failed")
        runs.append({
            "id": f"R-{1000 + i}",
            "skill": skill,
            "mode": mode,
            "label": label,
            "started_at": iso(started),
            "duration_s": rng.randint(3, 240),
            "status": status,
            "summary": rng.choice([
                "新增 3 IP + 1 子网段", "无变化", "新封 2 IP（sql×3）",
                "待清理 1 条（老化 44d）", "发现 1 个疑似 Beacon", "命中 0 签名",
            ]),
            "changes": {"added": rng.randint(0, 4), "removed": rng.randint(0, 2)},
        })
    return sorted(runs, key=lambda r: r["started_at"], reverse=True)


def gen_pipeline(rng: random.Random, bans: dict, findings: list) -> dict:
    """封禁编排状态机：各阶段计数（合成）。"""
    active = sum(1 for e in bans["entries"] if e["status"] == "active")
    return {
        "stages": [
            {"state": "detected", "label": "检测", "desc": "fail2ban/WAF/攻击日志/低频SSH 多源命中", "count": 52},
            {"state": "triage", "label": "研判", "desc": "白名单 / 住宅ISP / Bulletproof 铁律过滤", "count": 44},
            {"state": "intent", "label": "意图分析", "desc": "规则权重+行为特征 → 5 类意图打标", "count": 38},
            {"state": "banned", "label": "封禁执行", "desc": "iptables PERMA-BAN + 子网段拦截", "count": active},
            {"state": "observing", "label": "观察期", "desc": "GeoIP 缓存 / 老化验证（先查日志）", "count": 9},
            {"state": "cleaned", "label": "清理", "desc": "去重 + 老化删除（DRY-RUN 预览后执行）", "count": 6},
        ],
        "guards": [
            "已在 PERMA-BAN → 自动跳过",
            "白名单 → 绝对不封",
            "住宅 ISP /24 → 不封，标『疑似误封』",
            "Bulletproof /24 → 完整拦截",
            "高危（sql/xss/webshell）→ 1 次即封",
        ],
    }


def build(seed: int) -> dict:
    rng = random.Random(seed)
    now = datetime.now(TZ).replace(second=0, microsecond=0)
    bans = gen_bans(rng, now)
    findings = gen_hunt_findings(rng, now)
    return {
        "meta": {
            "generated_at": iso(now),
            "seed": seed,
            "source": "synthetic-demo",
            "safety_note": "全部为合成演示数据；IP 取自 RFC 5737 文档段，主机名 DEMO-* 前缀。",
            "window_days": 14,
        },
        "bans": bans,
        "intent_timeline": gen_intent_timeline(rng, now),
        "hunt_findings": findings,
        "runs": gen_runs(rng, now),
        "pipeline": gen_pipeline(rng, bans, findings),
    }


def main():
    ap = argparse.ArgumentParser(description="生成 dashboard 合成演示数据")
    ap.add_argument("--seed", type=int, default=20260722)
    args = ap.parse_args()

    data = build(args.seed)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    OUT_JS.write_text(
        "// 自动生成，勿手改 —— 重新生成: python3 generate_sample_data.py\n"
        "window.HERMES_DASHBOARD_DATA = " + json.dumps(data, ensure_ascii=False) + ";\n",
        encoding="utf-8",
    )
    print(f"✅ 已写入 {OUT_JSON}")
    print(f"✅ 已写入 {OUT_JS}")
    print(f"   bans={len(data['bans']['entries'])} findings={len(data['hunt_findings'])} runs={len(data['runs'])}")


if __name__ == "__main__":
    main()