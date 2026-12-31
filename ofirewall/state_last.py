from __future__ import annotations

from .accepted import load_accepted
from .view import document
from .accepted import apply_accepted
from .view import split_accepted
from pathlib import Path
from typing import Any, Dict, List

from .audit import audit_all
from .colours import C, color
from .config import CONFIG
from .grade import grade_color
from .loader import load_rulesets
from .render import render_report
from .ui import ask, err, hint, section, spinner_run, table

_LAST: Dict[str, Any] = {"reports": [], "rulesets": []}

_COMMON_PATHS = ["/etc/iptables/rules.v4", "/etc/iptables/rules.v6", "/etc/sysconfig/iptables",
                 "/etc/sysconfig/ip6tables", "/etc/nftables.conf", "/etc/ufw/user.rules",
                 "/etc/ufw/user6.rules", "/etc/default/ufw", "/etc/ufw/ufw.conf",
                 "/etc/firewalld/firewalld.conf", "/etc/firewalld/zones"]

def _remember(rulesets: List[Dict[str, Any]], reports: List[Dict[str, Any]]) -> None:
    _LAST["rulesets"] = rulesets
    _LAST["reports"] = reports

def _ask_paths() -> List[str]:
    hint("File or directory (iptables-save, nft list ruleset, ufw, firewalld). "
         "Separate several with ','.")
    raw = ask("Path(s)")
    return [p.strip().strip("'\"") for p in raw.split(",") if p.strip()]

def _without_accepted(reps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file") and reps:
        try:
            return split_accepted(apply_accepted(document(reps), load_accepted(CONFIG["accept_file"])))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return reps

def _audit_paths(paths: List[str], fmt: str = "auto") -> List[Dict[str, Any]]:
    rss = spinner_run(load_rulesets, paths, fmt, label="parsing")
    if not rss:
        err("No firewall data recognised in the given path(s).")
        return []
    for rs in [rs for rs in rss if rs["format"] == "unknown"]:
        err(f"Not graded: {rs['source']} (no firewall rule or chain in it)")
    rss = [rs for rs in rss if rs["format"] != "unknown"]
    if not rss:
        return []
    reps = _without_accepted(spinner_run(audit_all, rss, label="analysing"))
    _remember(rss, reps)
    return reps

def _show(reps: List[Dict[str, Any]], verbose: bool = True) -> None:
    for rep in reps:
        render_report(rep, CONFIG.get("min_severity", "info"), CONFIG.get("show_pass", True), verbose)
    if len(reps) > 1:
        render_batch_summary(reps)

def render_batch_summary(reps: List[Dict[str, Any]]) -> None:
    section("Summary")
    rows = []
    for r in reps:
        c = r["grade"]["counts"]
        rows.append([Path(r["source"]).name, r["format"], str(r["stats"]["rules"]),
                     grade_color(r["grade"]["grade"]), str(r["grade"]["score"]),
                     color(str(c["critical"]), C.RED + C.BOLD), color(str(c["high"]), C.RED),
                     color(str(c["medium"]), C.ORANGE), str(c["low"])])
    table(["source", "format", "rules", "grade", "score", "crit", "high", "med", "low"], rows, 36)
