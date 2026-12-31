from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .ports_data import NAMED_PORTS, SENSITIVE_PORTS, extra_admin_ports

PortSet = Optional[List[Tuple[int, int]]]

def _port_val(tok: str) -> Optional[int]:
    tok = tok.strip().lower()
    if tok.isdigit():
        v = int(tok)
        return v if 0 <= v <= 65535 else None
    return NAMED_PORTS.get(tok)

def parse_ports(text: str) -> Tuple[PortSet, List[str]]:
    """Parse '22', '80,443', '1000:2000', '{ 22, 1024-65535 }', 'ssh' → ranges."""
    if text is None:
        return None, []
    t = str(text).strip().strip("{}").strip()
    if not t or t in ("any", "*"):
        return None, []
    out: List[Tuple[int, int]] = []
    bad: List[str] = []
    for tok in re.split(r"[,\s]+", t):
        if not tok:
            continue
        m = re.fullmatch(r"(\d*)[:\-](\d*)", tok)
        if m:
            lo = _port_val(m.group(1)) if m.group(1) else 0
            hi = _port_val(m.group(2)) if m.group(2) else 65535
            if lo is None or hi is None:
                bad.append(tok); continue
            if lo > hi:
                lo, hi = hi, lo
            out.append((lo, hi))
        else:
            v = _port_val(tok)
            if v is None:
                bad.append(tok); continue
            out.append((v, v))
    if not out:
        return ([] if bad else None), bad
    out.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in out:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    if merged == [(0, 65535)] or merged == [(1, 65535)]:
        return None, bad
    return merged, bad

def ports_cover(a: PortSet, b: PortSet) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    for lo, hi in b:
        if not any(alo <= lo and hi <= ahi for alo, ahi in a):
            return False
    return True

def ports_overlap(a: PortSet, b: PortSet) -> bool:
    if a is None or b is None:
        return True
    return any(lo <= bhi and blo <= hi for lo, hi in a for blo, bhi in b)

def ports_contain(p: PortSet, port: int) -> bool:
    return p is None or any(lo <= port <= hi for lo, hi in p)

def ports_span(p: PortSet) -> int:
    if p is None:
        return 65536
    return sum(hi - lo + 1 for lo, hi in p)

def ports_str(p: PortSet) -> str:
    if p is None:
        return "any"
    if not p:
        return "(unresolved)"
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in p[:6]) + \
        (",…" if len(p) > 6 else "")

def sensitive_in(p: PortSet, proto: Optional[str]) -> List[Tuple[int, str, str]]:
    """List sensitive ports matched by a port set (None = all)."""
    hits: List[Tuple[int, str, str]] = []
    pool = dict(SENSITIVE_PORTS)
    for x in extra_admin_ports():
        pool.setdefault(x, (f"custom:{x}", "admin"))
    for port, (name, cls) in sorted(pool.items()):
        if proto == "udp" and port not in (69, 161, 162, 137, 1900, 5353, 623, 11211, 2049, 111):
            continue
        if ports_contain(p, port):
            hits.append((port, name, cls))
    return hits
