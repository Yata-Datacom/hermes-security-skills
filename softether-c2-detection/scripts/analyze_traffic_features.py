#!/usr/bin/env python3
"""隧道类 C2 流量特征分析（数据包级）。

用法:
    python3 analyze_traffic_features.py <pcap> [--json] [--min-pkts 30]

设计前提: 加密隧道看不到应用层明文，但**包长分布、心跳节奏、上下行对称性、TLS 握手特征**
四个维度合起来能把它从普通 HTTPS 里拉出来。所有阈值都有物理依据，见 references/traffic-features.md。

依赖: tshark（首选）。无 tshark 时退出并提示装 wireshark-cli。
"""
import json
import statistics
import subprocess
import sys
from collections import defaultdict

# ---------------- 阈值（与 references/traffic-features.md 一致） ----------------
TH = {
    "dur_long_s": 1800,        # 会话持续 > 30min
    "bytes_big": 5 * 1024 * 1024,
    "sym_low": 0.5, "sym_high": 2.0,
    "pct_large": 0.60,         # >1400B 占 60%（L2 帧封装特征）
    "mean_len_hi": 1100,
    "ia_cv_low": 0.30,         # 包间隔变异系数低 = 规律心跳
    "len_std_low": 300,        # 包长稳定 = 隧道帧
    "min_pkts": 200,
    "pct_small": 0.005,        # **带载荷**小包至少 0.5%（排除 TCP 纯 ACK 干扰）
    # 以下三项是「对称度核心判据」的门槛（与流量大小解耦）
    "sym_core_lo": 0.80,       # 对称比下限
    "sym_core_hi": 1.25,       # 对称比上限
    "sym_min_dur": 60,         # 会话至少 60s
    "sym_min_pkts": 100,       # 至少 100 包
    "cert_days_long": 3000,    # 自签常年证书
}

SUSPECT_PORTS = {"443", "8443", "992", "5555", "1194", "80"}


def tshark(*args):
    cmd = ["tshark"] + list(args)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        return out.stdout
    except FileNotFoundError:
        print("缺少 tshark，请先 dnf install -y wireshark-cli", file=sys.stderr)
        sys.exit(2)
    except subprocess.TimeoutExpired:
        print("tshark 超时", file=sys.stderr)
        sys.exit(3)


def flow_features(pcap, min_pkts):
    """按**双向会话**聚合。密钥取无序端点对，同时分别累计两个方向。

    为什么要双向：隧道与下载的核心差别在**上下行对称度**。
    下载型是 down >> up，隧道（尤其 L2 桥接 + 心跳）是近似对称。
    只按单向统计会把这个最有力的判据丢掉（实测踩过）。
    """
    out = tshark("-r", pcap, "-Y", "tcp", "-T", "fields",
                 "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst",
                 "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "frame.len", "-e", "tcp.len")
    sess = defaultdict(lambda: {"t": [], "lens": [], "bytes": 0, "small_payload": 0,
                                "dir": defaultdict(int), "ports": set(), "pkts_dir": defaultdict(int)})
    for line in out.splitlines():
        f = line.split("\t")
        if len(f) < 7 or not f[0] or not f[1]:
            continue
        try:
            ts = float(f[0]); ln = int(f[5]); payload = int(f[6]) if f[6] else 0
        except ValueError:
            continue
        a, b = f[1], f[2]
        # 无序会话键：字典序小的一端在前
        key = (a, b) if a <= b else (b, a)
        d = sess[key]
        d["t"].append(ts); d["lens"].append(ln); d["bytes"] += ln
        # 只统计**带载荷**的小包：TCP 纯 ACK（payload=0）不算心跳，否则下载会被误判
        if ln < 120 and payload > 0:
            d["small_payload"] += 1
        d["dir"][a] += ln
        d["pkts_dir"][a] += 1
        for p in (f[3], f[4]):
            if p:
                d["ports"].add(p)

    results = []
    for (a, b), d in sess.items():
        n = len(d["lens"])
        ts = sorted(d["t"])
        gaps = [x - y for y, x in zip(ts, ts[1:])]
        ia_mu = statistics.mean(gaps) if gaps else 0
        ia_cv = (statistics.pstdev(gaps) / ia_mu) if ia_mu else 99
        lens = d["lens"]
        mean_len = statistics.mean(lens)
        std_len = statistics.pstdev(lens) if n > 1 else 0
        pct_large = sum(1 for x in lens if x > 1400) / n
        pct_small = d["small_payload"] / n   # 带载荷的小包占比（不含纯 ACK）
        # 上下行对称度：用小端作为参照，取较大/较小字节量
        ba, bb = d["dir"].get(a, 0), d["dir"].get(b, 0)
        hi, lo = max(ba, bb), min(ba, bb)
        sym = (lo / hi) if hi else 0
        server_side = a if ba >= bb else b  # 发送更多字节的一端通常是服务端
        client = b if server_side == a else a
        # 服务端口 = 服务端发起时的源端口或客户端发起时的目的端口
        sport_candidates = [p for p in d["ports"]]
        results.append({
            "client": client, "server": server_side,
            "ports": sorted(sport_candidates),
            "pkts": n, "bytes": d["bytes"], "dur_s": round(ts[-1] - ts[0], 1),
            "up_bytes": ba if client == a else bb,
            "down_bytes": bb if client == a else ba,
            "symmetry": round(sym, 3),
            "mean_len": round(mean_len, 1), "std_len": round(std_len, 1),
            "pct_large": round(pct_large, 3), "pct_small": round(pct_small, 3),
            "ia_mu_s": round(ia_mu, 3), "ia_cv": round(ia_cv, 3),
            "enough": n >= min_pkts,
        })
    return results


def tls_features(pcap):
    """TLS 握手层特征：ALPN / SNI / 服务器套件 / 证书。"""
    out = {}
    ch = tshark("-r", pcap, "-Y", "tls.handshake.type==1", "-T", "fields",
                "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name",
                "-e", "tls.handshake.extensions_alpn_str", "-e", "tls.handshake.extensions.supported_version")
    pairs = set()
    no_alpn = set()
    for line in ch.splitlines():
        f = line.split("\t")
        if len(f) < 5 or not f[0]:
            continue
        k = f"{f[0]}:{f[1]}"
        pairs.add((k, f[2] or ""))
        if not f[3]:
            no_alpn.add(k)
    out["tls_client_hello"] = len([p for p in pairs])
    out["no_alpn_endpoints"] = sorted(no_alpn)

    cert = tshark("-r", pcap, "-Y", "tls.handshake.type==11", "-T", "fields",
                  "-e", "ip.src", "-e", "x509sat.uTF8String", "-e", "x509sat.printableString")
    certs = []
    for line in cert.splitlines():
        f = line.split("\t")
        if len(f) < 3:
            continue
        names = [x for x in f[1:] if x]
        if names:
            certs.append({"src": f[0], "names": names[:4]})
    out["server_certs"] = certs[:10]
    return out


def score(f):
    """会话评分（0-100）。阈值依据见 references/traffic-features.md。

    判据层级（实测得到）：
      ① 上下行对称 + 时长 + 包数  —— 与流量大小解耦，隧道最稳的特征
      ② 大包为主 **且** 有小包  —— 应用数据期特征（区分纯下载）
      ③ 心跳 CV —— 需要稳定节奏的会话
      ④ 端口/包长稳定 —— 辅助
    """
    s = 0
    hits = []
    # 1) 长会话
    if f["dur_s"] > TH["dur_long_s"]:
        s += 15; hits.append(f"长会话 {f['dur_s']}s")
    # 2) 上下行对称（核心，不绑定流量大小）
    sym = f["symmetry"]
    if TH["sym_core_lo"] <= sym <= TH["sym_core_hi"] and f["dur_s"] >= TH["sym_min_dur"] and f["pkts"] >= TH["sym_min_pkts"]:
        s += 25
        hits.append(f"上下行近似对称 {sym:.2f}（上 {f['up_bytes']//1024}KB / 下 {f['down_bytes']//1024}KB，{f['dur_s']}s/{f['pkts']}包）")
    elif TH["sym_low"] <= sym <= TH["sym_high"] and f["bytes"] > TH["bytes_big"]:
        s += 15
        hits.append(f"上下行大致均衡 {sym:.2f}（大流量）")
    # 3) 大包 + 小包交替；纯大包更像下载，只给低分
    if f["pct_large"] >= TH["pct_large"] and f["mean_len"] >= TH["mean_len_hi"]:
        if f["pct_small"] >= TH["pct_small"]:
            s += 20; hits.append(f"大包 {f['pct_large']:.0%} + 小包 {f['pct_small']:.1%}（数据+心跳交替）")
        else:
            s += 5; hits.append(f"大包为主 {f['pct_large']:.0%} 但几乎无小包（更像普通下载）")
    # 4) 心跳规律
    if f["ia_cv"] <= TH["ia_cv_low"] and f["pkts"] >= TH["min_pkts"]:
        s += 25; hits.append(f"心跳规律 IA-CV={f['ia_cv']}（{f['ia_mu_s']}s）")
    # 5) 包长稳定
    if f["std_len"] <= TH["len_std_low"] and f["pkts"] >= TH["min_pkts"]:
        s += 10; hits.append(f"包长稳定 std={f['std_len']}B")
    # 6) 端口
    if any(p in SUSPECT_PORTS for p in f["ports"]):
        s += 5; hits.append(f"端口 {','.join(f['ports'])}")
    return min(s, 100), hits


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    min_pkts = TH["min_pkts"]
    for a in sys.argv[1:]:
        if a.startswith("--min-pkts"):
            min_pkts = int(a.split("=")[1])
    if not args:
        print(__doc__); sys.exit(1)
    pcap = args[0]

    flows = flow_features(pcap, min_pkts)
    tls = tls_features(pcap)

    scored = []
    for f in flows:
        sc, hits = score(f)
        f["score"] = sc; f["hits"] = hits
        scored.append(f)
    scored.sort(key=lambda x: -x["score"])

    if as_json:
        print(json.dumps({"flows": scored[:50], "tls": tls}, ensure_ascii=False, indent=1))
        return

    print(f"=== 流量特征分析: {pcap} ===")
    enough = [f for f in flows if f["enough"]]
    thin = [f for f in flows if not f["enough"] and f["pkts"] >= 10]
    print(f"会话数 {len(flows)}｜样本充分（>= {min_pkts} 包）{len(enough)}｜样本不足 {len(thin)}（不足者单列，避免漏报）\n")
    if not scored:
        print("  无可评分会话")
    for f in scored[:12]:
        if f["score"] < 10:
            continue
        print(f"  [{f['score']:3d}分] {f['client']} <-> {f['server']}:{','.join(f['ports'])}")
        print(f"        包 {f['pkts']} / {f['bytes']//1024}KB / 时长 {f['dur_s']}s / 均值 {f['mean_len']}B / "
              f"大包 {f['pct_large']:.0%} / 小包 {f['pct_small']:.1%} / 对称 {f['symmetry']:.2f} / IA-CV {f['ia_cv']}")
        for h in f["hits"]:
            print(f"          · {h}")
    if thin:
        print("\n  -- 样本不足的会话（可能正是在空闲期的隧道，需延长采集再判）--")
        for f in sorted(thin, key=lambda x: -x["pkts"])[:6]:
            print(f"     {f['client']} <-> {f['server']}:{','.join(f['ports'])}  包 {f['pkts']} / {f['bytes']//1024}KB / 时长 {f['dur_s']}s")
    print("\n--- TLS 握手层 ---")
    print(f"  ClientHello 数: {tls['tls_client_hello']}")
    if tls["tls_client_hello"] == 0:
        print("  【注意】本次采集未包含握手（抓包开始时连接已建立）—— ALPN/证书判据只在握手窗口可见，"
              "要它生效必须先断开长连接或长时间在线监听")
    if tls["no_alpn_endpoints"]:
        print(f"  无 ALPN 的端点: {', '.join(tls['no_alpn_endpoints'][:6])}")
    else:
        print("  无 ALPN 的端点: 无（全部带 ALPN）")
    for c in tls["server_certs"][:5]:
        print(f"  证书({c['src']}): {', '.join(c['names'])}")
    print("\n判读：>=50 分高度可疑，>=25 分列入线索；需与主机侧结果合判，流量层不单独定罪。\n")


if __name__ == "__main__":
    main()
