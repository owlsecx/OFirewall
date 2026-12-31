from __future__ import annotations

from .ui import stamp
from .meta import __version__
from typing import Any, Callable, Dict, List

from .grade import compute_grade, compute_subscores

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    place = "/".join(str(f[k]) for k in ("table", "chain") if f.get(k))
    return {"rule": f["id"], "severity": f["severity"], "title": f["title"], "file": str(f.get("source") or ""),
            "line": int(f.get("line") or 0), "target": place, "evidence": str(f.get("evidence") or ""),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""), "refs": " / ".join(f.get("refs") or [])}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for r in rep["reports"] for f in r["findings"] if f["severity"] != "pass"]


def _rescored(r: Dict[str, Any], kept: List[Dict[str, Any]]) -> Dict[str, Any]:
    scored = [f for f in kept if f["severity"] != "pass"]
    subs   = compute_subscores(scored)
    return dict(r, findings=kept, subscores=subs, grade=compute_grade(subs, scored))


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The reports with only the findings that `keep` wants, scored again."""
    return dict(rep, reports=[_rescored(r, [f for f in r["findings"] if f["severity"] == "pass" or keep(_plain(f))])
                              for r in rep["reports"]])


def document(reports: List[Dict[str, Any]], min_sev: str = "info") -> Dict[str, Any]:
    """The reports of one run as one report."""
    return {"tool": "OFirewall", "version": __version__, "generated": stamp(), "min_severity": min_sev,
            "reports": reports, "accepted": [f for r in reports for f in r.get("accepted") or []],
            "accept_notes": [n for r in reports for n in r.get("accept_notes") or []]}


def split_accepted(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Each report with its own accepted findings; the notes go to the first one."""
    return [dict(r, accepted=[f for f in doc["accepted"] if f["file"] in (r["source"], *map(str, r["files"]))],
                 accept_notes=doc["accept_notes"] if i == 0 else []) for i, r in enumerate(doc["reports"])]


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    """The worst grade stands for the run."""
    worst = min((r["grade"] for r in rep["reports"]), key=lambda g: g["score"])
    return {"generated": rep["generated"], "root": "", "score": worst["score"], "grade": worst["grade"],
            "targets": [[r["format"], r["source"], r["grade"]["grade"]] for r in rep["reports"]],
            "notes": [w for r in rep["reports"] for w in r["warnings"][:20]]}
