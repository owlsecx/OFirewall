from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from .config import CONFIG
from .formats import _FRAMEWORK, detect_format, parse_text
from .model import new_ruleset
from .ui import err

_MAX_FILE = 25 * 1024 * 1024

def read_text_file(path: Path) -> str:
    if path.stat().st_size > _MAX_FILE:
        raise OSError(f"file too large (> {_MAX_FILE // 1048576} MB)")
    data = path.read_bytes()
    return data.decode("utf-8", errors="replace")

def collect_files(paths: List[str]) -> List[Path]:
    out: List[Path] = []
    for p in paths:
        pp = Path(p).expanduser()
        if path_is_dir(pp):
            for f in sorted(pp.rglob("*")):
                if path_is_file(f) and f.stat().st_size <= _MAX_FILE and not f.name.startswith(".") \
                        and f.suffix.lower() not in (".pyc", ".so", ".png", ".jpg", ".gz", ".zip"):
                    out.append(f)
        elif path_exists(pp):
            out.append(pp)
        else:
            err(f"Not found: {pp}") if sys.stdout.isatty() else \
                print(f"[WARN] not found: {pp}", file=sys.stderr)
    return out

def load_rulesets(paths: List[str], fmt: str = "auto") -> List[Dict[str, Any]]:
    """Parse files; ufw / firewalld fragments from one invocation are merged."""
    merged: Dict[str, Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []
    for f in collect_files(paths):
        try:
            text = read_text_file(f)
        except OSError as e:
            rs = new_ruleset(str(f), "unknown")
            rs["warnings"].append(f"{f}: {e}")
            out.append(rs); continue
        kind = detect_format(text, f.name) if fmt == "auto" else fmt
        fw = _FRAMEWORK.get(kind)
        if fw is None:
            if len(paths) == 1 and path_is_file(Path(paths[0]).expanduser()):
                rs = new_ruleset(str(f), "unknown")
                rs["warnings"].append(f"{f}: could not detect firewall format")
                out.append(rs)
            continue
        if fw in ("ufw", "firewalld"):
            if fw not in merged:
                merged[fw] = new_ruleset(str(f), fw)
                out.append(merged[fw])
            else:
                merged[fw]["source"] = str(Path(paths[0]).expanduser()) if len(paths) == 1 else "multiple"
            parse_text(text, str(f), kind, merged[fw])
            merged[fw].setdefault("files", []).append(str(f))
        else:
            out.append(parse_text(text, str(f), kind))
    return out

def live_capture() -> List[Dict[str, Any]]:
    """Read-only capture via iptables-save / ip6tables-save / nft list ruleset."""
    out: List[Dict[str, Any]] = []
    cmds = [("nft", ["nft", "list", "ruleset"]), ("iptables-save", ["iptables-save"]),
            ("ip6tables-save", ["ip6tables-save"])]
    tmo = float(CONFIG.get("live_timeout", 10.0))
    for name, cmd in cmds:
        if not shutil.which(cmd[0]):
            continue
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
        except (OSError, subprocess.TimeoutExpired) as e:
            rs = new_ruleset(f"live:{name}", "unknown")
            rs["warnings"].append(f"live:{name}: {e}")
            out.append(rs); continue
        if p.returncode != 0 or not p.stdout.strip():
            msg = (p.stderr or "no output").strip().splitlines()
            rs = new_ruleset(f"live:{name}", "unknown")
            rs["warnings"].append(f"live:{name}: {msg[0] if msg else 'failed'} (root required?)")
            out.append(rs); continue
        body = p.stdout
        rs = parse_text(body, f"live:{name}", "nftables" if name == "nft" else "iptables")
        if rs["rules"] or rs["chains"]:
            out.append(rs)
    return out
