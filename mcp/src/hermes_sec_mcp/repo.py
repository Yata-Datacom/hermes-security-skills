"""Discovery and safety guards for a skill repository.

No MCP dependency here on purpose: this module is testable on its own and is
also what a non-MCP user would import.

Layout convention (already used by this repository):

    <root>/<skill>/SKILL.md        (required, marks a skill)
    <root>/<skill>/SKILL.en.md     (optional English variant)
    <root>/<skill>/scripts/        (optional, *.sh / *.py)
    <root>/<skill>/knowledge/      (optional, configs/rules)
    <root>/<skill>/references/     (optional, long-form docs)
"""

from __future__ import annotations

import os
import platform
import re
from pathlib import Path

MARKER = "SKILL.md"
EXTRA_DIRS = ("knowledge", "references")
SCRIPT_SUFFIXES = (".sh", ".py")
TEXT_SUFFIXES = (".md", ".yaml", ".yml", ".conf", ".rules", ".json", ".txt", ".py", ".sh")

#: Scripts that change system state. Never callable without --allow-write + confirm=true.
WRITE_SCRIPT_NAMES = {
    "auto_block.sh",
    "ip_ban_sync.py",
    "ip_ban_sync_daily.sh",
    "ip_ban_sync_ips.sh",
    "ip_ban_cleanup.sh",
    "setup_cron.py",
    "full_hunt.sh",
}

#: Content heuristics for "this script writes to the host".
WRITE_TOKENS = (
    "iptables -A", "iptables -I", "iptables -D", "ipset add", "ipset destroy",
    "nft add", "systemctl stop", "systemctl disable", "systemctl restart",
    "crontab -", "INSERT INTO", "UPDATE ", "DELETE FROM", "rm -rf",
)

ROOT_TOKENS = ("EUID", "id -u", "sudo ", "SUDO_USER")


def looks_like_repo(p: Path) -> bool:
    try:
        return p.is_dir() and any(
            (d / MARKER).exists() for d in p.iterdir() if d.is_dir() and not d.name.startswith(".")
        )
    except OSError:
        return False


def resolve_root(explicit: str | os.PathLike | None = None) -> Path:
    """--root > $HERMES_SEC_SKILLS_ROOT > bundled wheel copy > source checkout > ~/.hermes/skills."""
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    if os.environ.get("HERMES_SEC_SKILLS_ROOT"):
        candidates.append(Path(os.environ["HERMES_SEC_SKILLS_ROOT"]).expanduser())
    candidates.append(here.parent / "skills")          # bundled into the wheel
    candidates.extend(here.parents)                     # running from a git checkout
    candidates.append(Path.home() / ".hermes" / "skills")
    for c in candidates:
        if looks_like_repo(c):
            return c.resolve()
    raise SystemExit(
        "no skill repo found; pass --root <path> or set HERMES_SEC_SKILLS_ROOT"
    )


def skills(root: Path) -> list[Path]:
    return sorted(
        (d for d in root.iterdir() if d.is_dir() and (d / MARKER).exists() and not d.name.startswith(".")),
        key=lambda d: d.name,
    )


def description(skill_dir: Path) -> str:
    try:
        for line in (skill_dir / MARKER).read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("description:"):
                return line.split(":", 1)[1].strip().strip("\"'")
    except OSError:
        pass
    return ""


def scripts(skill_dir: Path) -> list[Path]:
    d = skill_dir / "scripts"
    if not d.is_dir():
        return []
    return sorted(p for p in d.iterdir() if p.is_file() and p.suffix in SCRIPT_SUFFIXES)


def read_head(p: Path, n: int = 200) -> str:
    try:
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            return "".join(next(fh, "") for _ in range(n))
    except OSError:
        return ""


def needs_root(script: Path) -> bool:
    body = read_head(script)
    return any(tok in body for tok in ROOT_TOKENS)


def write_capable(script: Path) -> bool:
    if script.name in WRITE_SCRIPT_NAMES:
        return True
    body = read_head(script, 400)
    return any(tok in body for tok in WRITE_TOKENS)


def is_posix() -> bool:
    return os.name == "posix"


def is_linux() -> bool:
    return platform.system().lower() == "linux"


def is_root() -> bool:
    return is_posix() and hasattr(os, "geteuid") and os.geteuid() == 0


_SLUG = re.compile(r"^[A-Za-z0-9._-]+$")


def safe_child(base: Path, *parts: str) -> Path:
    """Join under `base`, refusing traversal, absolute paths and hidden escapes."""
    for part in parts:
        if not part or part in (".", "..") or part.startswith("/") or "\\" in part or ":" in part:
            raise ValueError(f"illegal path segment: {part!r}")
        if not _SLUG.match(part) and not any(part.endswith(s) or s in part for s in TEXT_SUFFIXES):
            raise ValueError(f"illegal path segment: {part!r}")
    target = (base.joinpath(*parts)).resolve()
    if base.resolve() not in target.parents and target != base.resolve():
        raise ValueError("path escapes the skill directory")
    return target


def find_skill(root: Path, name: str) -> Path:
    if not _SLUG.match(name):
        raise ValueError(f"illegal skill name: {name!r}")
    target = root / name
    if not target.is_dir() or not (target / MARKER).exists():
        raise ValueError(f"unknown skill: {name} (known: {', '.join(s.name for s in skills(root))})")
    return target


def classify(script: Path) -> dict:
    return {
        "needs_root": needs_root(script),
        "writes": write_capable(script),
        "posix_only": script.suffix == ".sh",
        "runs_here": script.suffix != ".sh" or is_posix(),
    }
