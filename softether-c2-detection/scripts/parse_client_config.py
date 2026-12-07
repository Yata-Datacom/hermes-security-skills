#!/usr/bin/env python3
"""解析 SoftEther 客户端/服务端配置，提取 C2 端点与账号信息。

用法: python3 parse_client_config.py <vpn_client.config | vpn_server.config | 目录>

SoftEther 配置是 declare 块嵌套格式：
    declare root
    {
        bool CheckServerCert false
        declare ClientOption
        {
            string Hostname 203.0.113.10
            uint Port 443
            string Hub L2
            string Username <account>
        }
    }

口令是加密字段（SoftEther 自有算法），本脚本**不做解密**：只安全提取端点/账号/加密开关，
并把 EncryptedPassword 的长度与片段带出来供人工或内存镜像离线分析。
"""
import re
import sys
from pathlib import Path

INTEREST = {
    "Hostname": "服务端地址",
    "Port": "服务端端口",
    "HubName": "Hub 名",
    "Hub": "Hub 名(旧版)",
    "Username": "账号",
    "AccountName": "本地账号名",
    "EncryptedPassword": "口令密文(全局)",
    "HashedPassword": "口令哈希(账号级)",
    "AuthType": "认证类型(1=匿名 2=口令 3=证书)",
    "MaxConnection": "最大并发连接",
    "UseCompress": "压缩",
    "UseEncrypt": "加密",
    "ProxyType": "代理类型",
    "ProxyHostname": "代理地址",
    "ProxyPort": "代理端口",
    "DontSavePassword": "不保存口令",
    "NoSavePassword": "不保存口令",
    "CheckServerCert": "是否校验证书",
    "StartupAccount": "开机自连",
    "ConnectionType": "连接类型",
}
CRED_KEYS = ("EncryptedPassword", "HashedPassword")


def parse_blocks(text: str):
    """解 SoftEther 的 declare 块。注意：`declare X` 与 `{` 可能分占两行（官方格式就是如此）。"""
    out = {}
    stack = []
    pending = None
    for raw in text.splitlines():
        line = raw.replace("\ufeff", "").strip()
        if not line or line.startswith("#"):
            continue
        if pending is not None:
            if line.startswith("{"):
                stack.append(pending)
                pending = None
                continue
            # 没有紧跟大括号（异常格式），仍然记下名字
            stack.append(pending)
            pending = None
        m = re.match(r"declare\s+(\w+)\s*\{?\s*$", line)
        if m:
            if "{" in line:
                stack.append(m.group(1))
            else:
                pending = m.group(1)
            continue
        if line.startswith("}"):
            if stack:
                stack.pop()
            continue
        # 普通行格式：<类型> <键> <值>（类型是 bool/byte/uint/uint64/string 等，不能当键）
        m = re.match(r"^(?:bool|byte|uint|uint64|int|int64|string|data)\s+(\w+)\s+(.+)$", line)
        if m and stack:
            out.setdefault(".".join(stack), {})[m.group(1)] = m.group(2).strip()
    return out


def walk(fp: Path):
    text = fp.read_text(encoding="utf-8-sig", errors="replace")
    blocks = parse_blocks(text)
    print(f"\n===== {fp} =====")
    print(f"大小 {fp.stat().st_size} 字节，块 {len(blocks)} 个")

    endpoint = {}
    for block, kv in blocks.items():
        rows = [(k, v) for k, v in kv.items() if k in INTEREST]
        if not rows:
            continue
        print(f"\n[{block}]")
        for k, v in rows:
            shown = v
            if k in CRED_KEYS:
                shown = f"{v[:40]}…（密文/哈希，{len(v)} 字符，不做离线爆破）"
            print(f"  {INTEREST[k]:24s} ({k}) = {shown}")
            if k in ("Hostname", "Port", "HubName", "Hub", "Username"):
                endpoint[k] = v

    if endpoint:
        host = endpoint.get("Hostname", "?")
        port = endpoint.get("Port", "?")
        hub = endpoint.get("HubName") or endpoint.get("Hub") or "?"
        print(f"\n>>> 端点汇总: {host}:{port}  Hub={hub}  账号={endpoint.get('Username','?')}")
    else:
        print("\n⚠ 未提取到 Hostname/Port/Hub/Username —— 配置可能被清空、格式异常，或这是服务端配置")

    if re.search(r"PasswordPlainText\s+\S", text):
        print("⚠ 发现明文口令字段 PasswordPlainText —— 按凭据泄露处置")

    hist = re.findall(r"declare\s+(ConnectHistory\w*)", text)
    if hist:
        print(f"历史连接记录块 {len(hist)} 个: {', '.join(hist[:6])}")
    if "DDnsClient" in blocks:
        print(f"[DDnsClient] {blocks['DDnsClient']}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    target = Path(sys.argv[1])
    if target.is_dir():
        files = sorted(p for p in target.rglob("*.config") if p.name.startswith("vpn_"))
    elif target.is_file():
        files = [target]
    else:
        files = []
    if not files:
        print(f"未找到 vpn_*.config（{target}）")
        sys.exit(2)
    for f in files:
        walk(f)
    print("\n提示：口令为 SoftEther 自有加密字段，不做离线暴力解；保留原文件作证据。")


if __name__ == "__main__":
    main()
