from __future__ import annotations

from typing import Any, Dict, Optional, Set

from .netaddr import nets_cover, nets_overlap, nets_str
from .portset import ports_cover, ports_overlap, ports_str

_HOOKS = {"INPUT": "input", "FORWARD": "forward", "OUTPUT": "output",
          "PREROUTING": "prerouting", "POSTROUTING": "postrouting"}

def new_rule(**kw: Any) -> Dict[str, Any]:
    r: Dict[str, Any] = {
        "source": "", "line": 0, "raw": "", "family": "ipv4", "table": "filter",
        "chain": "", "index": 0, "proto": None, "src": None, "dst": None,
        "sport": None, "dport": None, "iif": None, "oif": None, "state": None,
        "action": "", "target": "", "neg": set(), "extras": [], "limit": False,
        "log": False, "comment": "", "nat_to": "", "counters": None, "icmp": False,
    }
    r.update(kw)
    return r

def new_ruleset(source: str, fmt: str) -> Dict[str, Any]:
    return {"source": source, "format": fmt, "chains": {}, "rules": [], "meta": {},
            "warnings": [], "families": set(), "sets": {}}

def add_chain(rs: Dict[str, Any], family: str, table: str, name: str,
              policy: Optional[str] = None, hook: Optional[str] = None) -> Dict[str, Any]:
    key = (family, table, name)
    ch = rs["chains"].get(key)
    if ch is None:
        ch = {"family": family, "table": table, "name": name, "policy": None,
              "hook": None, "builtin": False, "rules": []}
        rs["chains"][key] = ch
    if policy:
        ch["policy"] = policy.upper()
    if hook:
        ch["hook"] = hook.lower()
        ch["builtin"] = True
    elif name in _HOOKS and ch["hook"] is None and rs["format"] in ("iptables", "ufw"):
        ch["hook"] = _HOOKS[name]; ch["builtin"] = True
    rs["families"].add(family)
    return ch

def add_rule(rs: Dict[str, Any], r: Dict[str, Any]) -> None:
    ch = add_chain(rs, r["family"], r["table"], r["chain"])
    r["index"] = len(ch["rules"])
    r["source"] = r["source"] or rs["source"]
    ch["rules"].append(r)
    rs["rules"].append(r)

def rule_matches_all(r: Dict[str, Any]) -> bool:
    """Rule matches every packet (no qualifiers)."""
    return (r["proto"] is None and r["src"] is None and r["dst"] is None and
            r["sport"] is None and r["dport"] is None and r["iif"] is None and
            r["oif"] is None and r["state"] is None and not r["extras"] and not r["neg"]
            and not r["limit"])

def _iface_cover(a: Optional[str], b: Optional[str]) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    if a.endswith("+") or a.endswith("*"):
        return b.startswith(a[:-1])
    return a == b

def _iface_overlap(a: Optional[str], b: Optional[str]) -> bool:
    if a is None or b is None:
        return True
    return _iface_cover(a, b) or _iface_cover(b, a)

def _proto_cover(a: Optional[str], b: Optional[str]) -> bool:
    return a is None or a == b

def _state_cover(a: Optional[Set[str]], b: Optional[Set[str]]) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return b <= a

def rule_covers(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    """True if every packet matched by B is also matched by A (conservative)."""
    if a["neg"] or a["extras"] or a["limit"]:
        return False
    if any(a.get(k) is not None for k in b["neg"]):
        return False
    if a["family"] != b["family"] and a["family"] != "inet":
        if not (a["family"] == "inet" or b["family"] == "inet"):
            return False
    return (_proto_cover(a["proto"], b["proto"]) and nets_cover(a["src"], b["src"]) and
            nets_cover(a["dst"], b["dst"]) and ports_cover(a["sport"], b["sport"]) and
            ports_cover(a["dport"], b["dport"]) and _iface_cover(a["iif"], b["iif"]) and
            _iface_cover(a["oif"], b["oif"]) and _state_cover(a["state"], b["state"]) and
            (a["proto"] is not None or (a["sport"] is None and a["dport"] is None)
             or b["proto"] is not None))

def rule_overlaps(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    if a["neg"] or b["neg"]:
        return False
    if a["proto"] and b["proto"] and a["proto"] != b["proto"]:
        return False
    if a["state"] is not None and b["state"] is not None and not (a["state"] & b["state"]):
        return False
    return (nets_overlap(a["src"], b["src"]) and nets_overlap(a["dst"], b["dst"]) and
            ports_overlap(a["sport"], b["sport"]) and ports_overlap(a["dport"], b["dport"]) and
            _iface_overlap(a["iif"], b["iif"]) and _iface_overlap(a["oif"], b["oif"]))

def rule_signature(r: Dict[str, Any]) -> str:
    return "|".join([r["family"], r["table"], r["chain"], str(r["proto"]), nets_str(r["src"]),
                     nets_str(r["dst"]), ports_str(r["sport"]), ports_str(r["dport"]),
                     str(r["iif"]), str(r["oif"]), ",".join(sorted(r["state"] or [])),
                     r["action"], r["target"], ",".join(sorted(r["neg"])),
                     ";".join(r["extras"]), str(r["limit"])])

def describe_rule(r: Dict[str, Any]) -> str:
    parts = [f"{r['chain']}#{r['index']+1}"]
    if r["proto"]:
        parts.append(r["proto"])
    if r["iif"]:
        parts.append(f"in={'!' if 'iif' in r['neg'] else ''}{r['iif']}")
    if r["src"] is not None:
        parts.append(f"src={nets_str(r['src'])}")
    if r["dst"] is not None:
        parts.append(f"dst={nets_str(r['dst'])}")
    if r["dport"] is not None:
        parts.append(f"dport={ports_str(r['dport'])}")
    if r["state"]:
        parts.append("state=" + ",".join(sorted(r["state"])))
    if r["extras"]:
        parts.append("+" + str(len(r["extras"])) + " match(es)")
    parts.append("→ " + (r["action"] + (" " + r["target"] if r["target"] else "")))
    return " ".join(parts)
