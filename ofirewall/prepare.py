from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from .model import _HOOKS, rule_matches_all

def _is_filter_chain(rs: Dict[str, Any], ch: Dict[str, Any]) -> bool:
    if rs["format"] == "nftables":
        return ch.get("ctype", "filter") == "filter" and ch["family"] not in ("arp", "bridge", "netdev")
    return ch["table"] == "filter"

def prepare(rs: Dict[str, Any]) -> None:
    """Propagate hooks into user chains through jump/goto edges."""
    for ch in rs["chains"].values():
        ch["eff_hook"] = ch["hook"]
        ch["refs"] = 0
    by_name: Dict[Tuple[str, str, str], Dict[str, Any]] = rs["chains"]
    for r in rs["rules"]:
        if r["action"] in ("JUMP", "GOTO") and r["target"]:
            tgt = by_name.get((r["family"], r["table"], r["target"]))
            if tgt is not None:
                tgt["refs"] += 1
    changed, guard = True, 0
    while changed and guard < 20:
        changed, guard = False, guard + 1
        for ch in by_name.values():
            if not ch["eff_hook"]:
                continue
            for r in ch["rules"]:
                if r["action"] in ("JUMP", "GOTO") and r["target"]:
                    tgt = by_name.get((r["family"], r["table"], r["target"]))
                    if tgt is not None and not tgt["eff_hook"]:
                        tgt["eff_hook"] = ch["eff_hook"]; changed = True
    for r in rs["rules"]:
        ch = by_name.get((r["family"], r["table"], r["chain"]))
        r["hook"] = ch["eff_hook"] if ch else None
        r["filter"] = _is_filter_chain(rs, ch) if ch else False

def flatten(rs: Dict[str, Any], ch: Dict[str, Any], depth: int = 0,
            seen: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    """Evaluation-order rule list with user chains inlined (cycle-safe)."""
    seen = seen or set()
    out: List[Dict[str, Any]] = []
    if depth > 8 or ch["name"] in seen:
        return out
    seen = seen | {ch["name"]}
    for r in ch["rules"]:
        out.append(r)
        if r["action"] in ("JUMP", "GOTO") and r["target"]:
            tgt = rs["chains"].get((r["family"], r["table"], r["target"]))
            if tgt is not None:
                out.extend(flatten(rs, tgt, depth + 1, seen))
    return out

_MERGE_KEYS = ("proto", "src", "dst", "sport", "dport", "iif", "oif", "state")

def effective_rules(rs: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Rules reachable from hooked chains, with caller (jump) qualifiers inherited."""
    out: List[Dict[str, Any]] = []

    def walk(ch: Dict[str, Any], ctx: Optional[Dict[str, Any]], depth: int, seen: Set[str]) -> None:
        if depth > 8 or ch["name"] in seen:
            return
        for r in ch["rules"]:
            m = r
            if ctx is not None:
                m = dict(r)
                for k in _MERGE_KEYS:
                    if m[k] is None:
                        m[k] = ctx[k]
                m["neg"] = set(r["neg"]) | set(ctx["neg"])
                m["extras"] = list(r["extras"]) + list(ctx["extras"])
                m["limit"] = r["limit"] or ctx["limit"]
                m["hook"], m["filter"] = ctx["hook"], ctx["filter"]
            out.append(m)
            if r["action"] in ("JUMP", "GOTO") and r["target"]:
                tgt = rs["chains"].get((r["family"], r["table"], r["target"]))
                if tgt is not None and not tgt["hook"]:
                    walk(tgt, m, depth + 1, seen | {ch["name"]})

    for ch in list(rs["chains"].values()):
        if ch["hook"]:
            walk(ch, None, 0, set())
    return out

def hook_groups(rs: Dict[str, Any], hook: str) -> List[Dict[str, Any]]:
    """Group base chains of a hook by (family, zone) → flow + effective policy."""
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for ch in rs["chains"].values():
        if ch["hook"] != hook or not _is_filter_chain(rs, ch):
            continue
        key = (ch["family"], ch.get("zone", ""))
        g = groups.setdefault(key, {"family": ch["family"], "zone": ch.get("zone", ""),
                                    "chains": [], "policy": None, "flow": []})
        g["chains"].append(ch)
    for g in groups.values():
        g["chains"].sort(key=lambda c: (0 if c["name"] in _HOOKS else 1, str(c.get("priority", "0"))))
        pols = [c["policy"] for c in g["chains"] if c["policy"]]
        if any(p in ("DROP", "REJECT") for p in pols):
            g["policy"] = next(p for p in pols if p in ("DROP", "REJECT"))
        elif pols:
            g["policy"] = "ACCEPT"
        for c in g["chains"]:
            g["flow"].extend(flatten(rs, c))
        g["catchall"] = None
        for r in g["flow"]:
            if r["action"] in ("DROP", "REJECT", "ACCEPT") and rule_matches_all(r) and \
                    rs["chains"].get((r["family"], r["table"], r["chain"]), {}).get("hook") == hook:
                g["catchall"] = r
                break
        if g["catchall"] is not None:
            g["effective"] = g["catchall"]["action"]
        else:
            g["effective"] = g["policy"] or "UNKNOWN"
    return list(groups.values())
