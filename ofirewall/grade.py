from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from .colours import C, color
from .severity import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_rank

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 72: return "B"
    if score >= 58: return "C"
    if score >= 45: return "D"
    if score >= 30: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def compute_subscores(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """100 per category minus diminishing penalties (same check repeated costs less)."""
    subs = {c: 100.0 for c in CATEGORIES}
    seen: Dict[str, int] = {}
    for f in sorted(findings, key=lambda x: sev_rank(x["severity"])):
        k = seen.get(f["id"], 0)
        seen[f["id"]] = k + 1
        subs[f["category"]] = subs.get(f["category"], 100.0) - _SEV_PENALTY.get(f["severity"], 0) * (0.6 ** k)
    return {c: max(0, int(round(v))) for c, v in subs.items()}

def compute_grade(subscores: Dict[str, int], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_w = sum(w for _, w in CATEGORIES.values())
    score = sum(subscores.get(c, 100) * w for c, (_, w) in CATEGORIES.items()) / total_w
    caps: List[str] = []
    crit = [x for x in findings if x["severity"] == "critical"]
    if crit:
        score = min(score, 44.0)
        caps.append(f"{len(crit)} critical finding(s) cap the grade at E")
        if len(crit) >= 3:
            score = min(score, 29.0)
            caps.append("≥3 critical findings cap the grade at F")
    highs = sum(1 for x in findings if x["severity"] == "high")
    if highs >= 3:
        score = min(score, 57.0)
        caps.append(f"{highs} high-severity findings cap the grade at D")
    elif highs:
        score = min(score, 84.0)
        caps.append("high-severity finding(s) prevent an A grade")
    if any(x["severity"] == "medium" for x in findings) and score >= 95:
        score = 94.0
        caps.append("medium findings prevent A+")
    counts = {s: sum(1 for x in findings if x["severity"] == s) for s in SEVERITIES}
    return {"score": round(score, 1), "grade": _letter(score), "caps": caps, "counts": counts}

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def _pass(cat: str, title: str, source: str) -> Dict[str, Any]:
    return {"id": "OFW-PASS", "check": "pass", "category": cat, "severity": "pass",
            "title": title, "detail": "", "fix": "", "refs": [], "evidence": "",
            "source": source, "line": 0, "chain": "", "table": ""}

def _dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, int, str]] = set()
    out = []
    for f in findings:
        key = (f["id"], f["source"], f["line"], f["title"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
