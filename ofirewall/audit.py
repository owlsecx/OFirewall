from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Optional, Set

from .checks import check_exposure, check_hygiene, check_ipv6_icmp, check_logging, check_ordering, check_policy, check_shadowing
from .finding import finding
from .grade import _dedupe, _pass, compute_grade, compute_subscores
from .meta import __version__
from .prepare import hook_groups, prepare
from .severity import sev_at_least, sev_rank
from .ui import stamp

def audit_ruleset(rs: Dict[str, Any], ctx: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ctx = ctx or {}
    t0 = time.time()
    prepare(rs)
    groups = {h: hook_groups(rs, h) for h in ("input", "forward", "output")}
    findings: List[Dict[str, Any]] = []
    for fn in (lambda: check_policy(rs, groups), lambda: check_exposure(rs),
               lambda: check_shadowing(rs), lambda: check_ordering(rs, groups),
               lambda: check_logging(rs, groups), lambda: check_ipv6_icmp(rs, groups, ctx),
               lambda: check_hygiene(rs)):
        try:
            findings.extend(fn())
        except Exception as e:  # analysis must never abort the whole report
            findings.append(finding("OFW-063", source=rs["source"], severity="info",
                                    title="Internal check error",
                                    detail=f"{e.__class__.__name__}: {e}"))
    findings = _dedupe(findings)
    if rs["format"] == "unknown":
        findings = [finding("OFW-063", source=rs["source"], title="Input not recognised as a firewall "
                            "ruleset", detail="; ".join(rs["warnings"][:3]))]
    known = rs["format"] != "unknown"
    cats_hit = {f["category"] for f in findings if sev_at_least(f["severity"], "low")}
    passes = {"exposure": "No world-exposed sensitive services detected",
              "policy": "Default-deny policy in effect on inbound paths",
              "shadow": "No shadowed, redundant or conflicting rules",
              "ordering": "Conntrack / loopback ordering looks correct",
              "logging": "Denied traffic is logged with rate limits",
              "ipv6": "IPv6 and ICMP coverage looks correct",
              "hygiene": "Ruleset is well-formed and tidy"}
    for c, t in passes.items():
        if known and c not in cats_hit:
            findings.append(_pass(c, t, rs["source"]))
    scored = [f for f in findings if f["severity"] != "pass"]
    subs = compute_subscores(scored)
    grade = compute_grade(subs, scored)
    findings.sort(key=lambda f: (sev_rank(f["severity"]), f["category"], f["line"]))
    stats = {
        "chains": len(rs["chains"]), "rules": len(rs["rules"]),
        "families": sorted(rs["families"]),
        "tables": sorted({f"{c['family']}/{c['table']}" for c in rs["chains"].values()}),
        "base_chains": [f"{c['family']}/{c['table']}/{c['name']}:{c['hook']}:{c['policy'] or '-'}"
                        for c in rs["chains"].values() if c["hook"]],
        "effective": {h: [f"{g['family']}{'/' + g['zone'] if g['zone'] else ''}={g['effective']}"
                          for g in gs] for h, gs in groups.items()},
        "elapsed_ms": int((time.time() - t0) * 1000),
    }
    rep = {"source": rs["source"], "format": rs["format"], "files": rs.get("files", [rs["source"]]),
           "stats": stats, "findings": findings, "subscores": subs, "grade": grade,
           "warnings": rs["warnings"][:200], "generated": stamp(), "tool": f"OFirewall {__version__}"}
    if rs["format"] == "unknown":
        rep["grade"] = {"score": 0.0, "grade": "N/A", "caps": ["input not recognised"],
                        "counts": grade["counts"]}
    rep["fingerprint"] = audit_fingerprint(rep)
    return rep

def audit_fingerprint(rep: Dict[str, Any]) -> str:
    h = hashlib.sha256()
    for f in rep["findings"]:
        h.update(f"{f['id']}|{f['severity']}|{f['title']}|{f['line']}".encode())
    return h.hexdigest()[:16]

def audit_all(rulesets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ctx = {"has_v6": any(("ipv6" in rs["families"] or "inet" in rs["families"])
                         for rs in rulesets if rs["format"] in ("iptables", "nftables"))}
    return [audit_ruleset(rs, ctx) for rs in rulesets]

def filter_findings(rep: Dict[str, Any], min_sev: str = "info",
                    show_pass: bool = True) -> List[Dict[str, Any]]:
    out = []
    for f in rep["findings"]:
        if f["severity"] == "pass":
            if show_pass:
                out.append(f)
        elif sev_at_least(f["severity"], min_sev):
            out.append(f)
    return out

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    out = []
    for f in rep["findings"]:
        if f["severity"] in ("pass", "info") or f["id"] in seen:
            continue
        seen.add(f["id"]); out.append(f)
        if len(out) >= n:
            break
    return out
