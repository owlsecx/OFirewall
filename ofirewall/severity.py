from __future__ import annotations

from typing import Dict, List, Tuple

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "exposure": ("Service Exposure",        30),
    "policy":   ("Default Policy",          22),
    "shadow":   ("Shadowing / Redundancy",  12),
    "ordering": ("Ordering / Conntrack",    12),
    "logging":  ("Logging & Visibility",     8),
    "ipv6":     ("IPv6 / ICMP Coverage",     8),
    "hygiene":  ("Ruleset Hygiene",          8),
}

def sev_rank(sev: str) -> int:
    """critical=0 … pass=5; unknown → info."""
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return SEVERITIES.index("info")

def sev_at_least(sev: str, threshold: str) -> bool:
    return sev_rank(sev) <= sev_rank(threshold)

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))
