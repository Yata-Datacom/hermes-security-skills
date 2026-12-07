"""CLI entry point: `hermes-sec-mcp [--root DIR] [--allow-write] [--transport stdio|http]`.

stdout belongs to the MCP wire protocol, so every log line goes to stderr.
"""

from __future__ import annotations

import argparse
import sys

from .server import VERSION, build
from . import repo as R


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hermes-sec-mcp",
                                 description="Serve a security skill repository over MCP.")
    ap.add_argument("-r", "--root", help="repository root (default: auto-detect)")
    ap.add_argument("--allow-write", action="store_true",
                    help="permit host-modifying scripts (still requires confirm=true per call)")
    ap.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8321)
    ap.add_argument("--version", action="version", version=f"hermes-sec-mcp {VERSION}")
    a = ap.parse_args(argv)

    root = R.resolve_root(a.root)
    names = ", ".join(s.name for s in R.skills(root))
    print(f"[hermes-sec-mcp {VERSION}] root={root.as_posix()} skills=[{names}] "
          f"allow_write={a.allow_write} transport={a.transport}", file=sys.stderr, flush=True)

    mcp = build(root, allow_write=a.allow_write)
    if a.transport == "stdio":
        mcp.run("stdio")
    else:
        print(f"[hermes-sec-mcp] http://{a.host}:{a.port}/mcp  (localhost only by default)",
              file=sys.stderr, flush=True)
        mcp.run("streamable-http", host=a.host, port=a.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
