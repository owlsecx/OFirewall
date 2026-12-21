from __future__ import annotations

import ipaddress
import re
from typing import Any, List, Optional, Tuple

AnyNet = Any  # ipaddress.IPv4Network | IPv6Network

_PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_LOOP_V4 = ipaddress.ip_network("127.0.0.0/8")

def parse_addr_list(text: str) -> Tuple[Optional[List[AnyNet]], List[str]]:
    """Parse '1.2.3.4,10.0.0.0/8' → (nets or None for ANY, unparsed tokens)."""
    nets: List[AnyNet] = []
    bad: List[str] = []
    if text is None:
        return None, bad
    t = str(text).strip().strip("{}").strip()
    if not t or t.lower() in ("any", "anywhere", "0/0", "*", "anywhere (v6)"):
        return None, bad
    for tok in re.split(r"[,\s]+", t):
        tok = tok.strip().strip("\"'")
        if not tok:
            continue
        if tok.lower() in ("any", "anywhere", "0/0"):
            return None, bad
        if "-" in tok and "/" not in tok and ":" not in tok:
            a, _, b = tok.partition("-")
            try:
                first, last = ipaddress.ip_address(a), ipaddress.ip_address(b)
                nets.extend(ipaddress.summarize_address_range(first, last))
                continue
            except ValueError:
                bad.append(tok); continue
        try:
            n = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            bad.append(tok); continue
        if n.prefixlen == 0:
            return None, bad
        nets.append(n)
    if not nets and bad:
        return [], bad
    return (nets or None), bad

def nets_cover(a: Optional[List[AnyNet]], b: Optional[List[AnyNet]]) -> bool:
    """True if address set A ⊇ B (None = ANY)."""
    if a is None:
        return True
    if b is None:
        return False
    for nb in b:
        if not any(nb.version == na.version and nb.subnet_of(na) for na in a):
            return False
    return True

def nets_overlap(a: Optional[List[AnyNet]], b: Optional[List[AnyNet]]) -> bool:
    if a is None or b is None:
        return True
    return any(x.version == y.version and x.overlaps(y) for x in a for y in b)

def nets_str(n: Optional[List[AnyNet]]) -> str:
    if n is None:
        return "any"
    if not n:
        return "(unresolved)"
    s = ",".join(str(x) for x in n[:4])
    return s + (f",+{len(n)-4}" if len(n) > 4 else "")

def is_world(n: Optional[List[AnyNet]]) -> bool:
    return n is None

def is_private_only(n: Optional[List[AnyNet]]) -> bool:
    if n is None or not n:
        return False
    for x in n:
        if x.version == 4 and not (any(x.subnet_of(p) for p in _PRIVATE_V4) or x.subnet_of(_LOOP_V4)):
            return False
        if x.version == 6 and not (x.is_private or x.is_link_local or x.is_loopback):
            return False
    return True
