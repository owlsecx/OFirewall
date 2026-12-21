from __future__ import annotations

from typing import Any, Dict, Optional

from .rules_catalog import RULES
from .severity import _SEV_PENALTY

def finding(check_id: str, title: str = "", detail: str = "", evidence: str = "",
            rule: Optional[Dict[str, Any]] = None, severity: str = "",
            source: str = "", line: int = 0) -> Dict[str, Any]:
    meta = RULES.get(check_id, {"cat": "hygiene", "sev": "info", "name": "custom",
                                "title": check_id, "fix": "", "refs": []})
    sev = severity or meta["sev"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    if rule is not None:
        source = source or rule.get("source", "")
        line = line or int(rule.get("line", 0) or 0)
        evidence = evidence or rule.get("raw", "")
    return {
        "id": check_id, "check": meta["name"], "category": meta["cat"],
        "severity": sev, "title": title or meta["title"], "detail": detail,
        "fix": meta["fix"], "refs": list(meta["refs"]), "evidence": evidence[:300],
        "source": source, "line": line,
        "chain": (rule or {}).get("chain", ""), "table": (rule or {}).get("table", ""),
    }
