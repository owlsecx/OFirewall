from __future__ import annotations

from .accepted import accepted_text
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import filter_findings, top_actions
from .colours import C, color
from .grade import grade_color
from .netaddr import nets_str
from .portset import ports_str
from .prepare import prepare
from .severity import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .ui import info, print_header, section, table, wrap_print

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0.0, min(100.0, score)) / 100)
    clr = C.GREEN if score >= 72 else C.YELLOW if score >= 45 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    st = rep["stats"]
    section("Ruleset")
    print(f"  │ Source   : {color(rep['source'], C.CYAN)}")
    print(f"  │ Format   : {color(rep['format'], C.WHITE)}   Families: {', '.join(st['families']) or '-'}")
    print(f"  │ Chains   : {st['chains']}   Rules: {st['rules']}   Tables: {', '.join(st['tables'][:6]) or '-'}")
    for h in ("input", "forward", "output"):
        eff = st["effective"].get(h) or []
        if eff:
            txt = ", ".join(eff)
            clr = C.RED if "=ACCEPT" in txt else C.GREEN
            print(f"  │ {h.upper():<8} : {color(txt, clr)}")
    if rep["warnings"]:
        nw = len(rep["warnings"])
        print(f"  │ {color(str(nw) + ' parse warning(s) — see OFW-063', C.ORANGE)}")

def render_grade(rep: Dict[str, Any]) -> None:
    g = rep["grade"]
    section("Grade")
    print(f"  │ Overall : {grade_color(g['grade'])}  {color(str(g['score']) + '/100', C.WHITE)}  "
          f"{score_bar(g['score'])}")
    for cat, (name, w) in CATEGORIES.items():
        sc = rep["subscores"].get(cat, 100)
        print(f"  │   {name:<24} {score_bar(sc, 16)} {sc:>3}  {color(f'w{w}', C.DIM)}")
    c = g["counts"]
    print("  │ Findings: " + "  ".join(color(f"{s}:{c.get(s, 0)}", _SEV_COLOR[s])
                                       for s in SEVERITIES if s != "pass"))
    for cap in g["caps"]:
        print(f"  │ {color('cap: ' + cap, C.ORANGE)}")

def render_findings(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = True,
                    verbose: bool = True, categories: Optional[List[str]] = None) -> None:
    ff = [f for f in filter_findings(rep, min_sev, show_pass)
          if not categories or f["category"] in categories]
    for cat, (name, _) in CATEGORIES.items():
        items = [f for f in ff if f["category"] == cat]
        if not items:
            continue
        section(f"{name}  ({rep['subscores'].get(cat, 100)}/100)")
        for f in items:
            loc = f"  {color(Path(f['source']).name + ':' + str(f['line']), C.DIM)}" if f["line"] else ""
            idt = color(f["id"], C.DIM) if f["id"] != "OFW-PASS" else ""
            print(f"  │ {sev_label(f['severity'])} {color(f['title'], C.WHITE)} {idt}{loc}")
            if verbose and f["severity"] != "pass":
                if f["detail"]:
                    wrap_print(f["detail"], 8, C.DIM)
                if f["evidence"] and f["evidence"] not in f["detail"]:
                    wrap_print("» " + f["evidence"], 8, C.BLUE)
                if f["fix"]:
                    wrap_print("fix: " + f["fix"], 8, C.GREEN)
                if f["refs"] and verbose:
                    wrap_print("ref: " + f["refs"][0], 8, C.DIM)

def render_report(rep: Dict[str, Any], min_sev: str = "info", show_pass: bool = True,
                  verbose: bool = True) -> None:
    print_header(f"OFirewall Report — {Path(rep['source']).name}")
    render_summary(rep)
    render_grade(rep)
    render_findings(rep, min_sev, show_pass, verbose)
    top = top_actions(rep)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")
    print()
    print(accepted_text(rep), end="")

def render_rule_table(rs: Dict[str, Any], limit: int = 200) -> None:
    prepare(rs)
    rows = []
    for r in rs["rules"][:limit]:
        act = r["action"] + (" " + r["target"] if r["target"] else "")
        clr = C.GREEN if r["action"] == "ACCEPT" else C.RED if r["action"] in ("DROP", "REJECT") else C.CYAN
        rows.append([str(r["line"]), f"{r['family']}/{r['table']}", r["chain"], r["hook"] or "-",
                     r["proto"] or "any", nets_str(r["src"]), ports_str(r["dport"]),
                     ",".join(sorted(r["state"])) if r["state"] else "-", color(act, clr)])
    table(["line", "fam/table", "chain", "hook", "proto", "src", "dport", "state", "verdict"], rows, 28)
    if len(rs["rules"]) > limit:
        info(f"… {len(rs['rules']) - limit} more rule(s)")
