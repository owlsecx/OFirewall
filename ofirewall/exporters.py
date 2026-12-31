from __future__ import annotations

from .accepted import accepted_text
from .view import document
from .html_report import report_to_html
import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from .audit import filter_findings
from .meta import __version__, __website__
from .rules_catalog import RULES
from .severity import CATEGORIES, _SARIF_LEVEL
from .ui import stamp

def _export_findings(rep: Dict[str, Any], min_sev: str) -> List[Dict[str, Any]]:
    return filter_findings(rep, min_sev, show_pass=False)

def report_to_txt(reports: List[Dict[str, Any]], min_sev: str = "info") -> str:
    buf = io.StringIO()
    buf.write(f"OFirewall {__version__} — Offline Firewall Ruleset Audit\n")
    buf.write(f"Generated: {stamp()}   ({__website__})\n" + "=" * 70 + "\n")
    for rep in reports:
        g = rep["grade"]
        buf.write(f"\nSource : {rep['source']}\nFormat : {rep['format']}\n")
        buf.write(f"Rules  : {rep['stats']['rules']} in {rep['stats']['chains']} chain(s)\n")
        buf.write(f"Grade  : {g['grade']}  ({g['score']}/100)\n")
        for c in g["caps"]:
            buf.write(f"  cap  : {c}\n")
        buf.write("Subscores:\n")
        for cat, (name, _) in CATEGORIES.items():
            buf.write(f"  {name:<26} {rep['subscores'].get(cat, 100):>3}\n")
        buf.write("-" * 70 + "\n")
        for f in _export_findings(rep, min_sev):
            loc = f"{f['source']}:{f['line']}" if f["line"] else f["source"]
            buf.write(f"[{f['severity'].upper():<8}] {f['id']} {f['title']}\n")
            buf.write(f"    at   : {loc}\n")
            if f["detail"]:
                buf.write(f"    info : {f['detail']}\n")
            if f["evidence"]:
                buf.write(f"    rule : {f['evidence']}\n")
            if f["fix"]:
                buf.write(f"    fix  : {f['fix']}\n")
            for ref in f["refs"]:
                buf.write(f"    ref  : {ref}\n")
        buf.write("=" * 70 + "\n")
    return buf.getvalue() + "".join(accepted_text(rep) for rep in reports)

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(reports: List[Dict[str, Any]], min_sev: str = "info") -> str:
    out = [f"# OFirewall Audit Report", "",
           f"*Generated {stamp()} by OFirewall {__version__} — {__website__}*", ""]
    for rep in reports:
        g = rep["grade"]
        out += [f"## `{rep['source']}`", "",
                f"| Format | Rules | Chains | Grade | Score |", "|---|---|---|---|---|",
                f"| {rep['format']} | {rep['stats']['rules']} | {rep['stats']['chains']} | "
                f"**{g['grade']}** | {g['score']} |", ""]
        out += ["### Subscores", "", "| Category | Score |", "|---|---|"]
        out += [f"| {name} | {rep['subscores'].get(cat, 100)} |" for cat, (name, _) in CATEGORIES.items()]
        out += ["", "### Findings", "", "| Severity | ID | Title | Location | Fix |", "|---|---|---|---|---|"]
        for f in _export_findings(rep, min_sev):
            loc = f"{Path(f['source']).name}:{f['line']}" if f["line"] else Path(f["source"]).name
            out.append(f"| {f['severity'].upper()} | {f['id']} | {_md_esc(f['title'])} | "
                       f"{_md_esc(loc)} | {_md_esc(f['fix'])} |")
        details = [f for f in _export_findings(rep, min_sev) if f["detail"] or f["evidence"]]
        if details:
            out += ["", "<details><summary>Details</summary>", ""]
            for f in details:
                out.append(f"- **{f['id']}** {_md_esc(f['detail'])}" +
                           (f" — `{_md_esc(f['evidence'])}`" if f["evidence"] else ""))
            out += ["", "</details>"]
        out.append("")
    return "\n".join(out) + "\n" + "".join(accepted_text(rep, "md") for rep in reports)

def report_to_json(reports: List[Dict[str, Any]], min_sev: str = "info") -> str:
    data = []
    for rep in reports:
        d = dict(rep)
        d["findings"] = _export_findings(rep, min_sev)
        data.append(d)
    return json.dumps(document(data, min_sev), indent=2, default=str)

def report_to_csv(reports: List[Dict[str, Any]], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["source", "format", "grade", "score", "id", "severity", "category",
                "title", "file", "line", "chain", "detail", "evidence", "fix"])
    for rep in reports:
        for f in _export_findings(rep, min_sev):
            w.writerow([rep["source"], rep["format"], rep["grade"]["grade"], rep["grade"]["score"],
                        f["id"], f["severity"], f["category"], f["title"], f["source"], f["line"],
                        f["chain"], f["detail"], f["evidence"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(reports: List[Dict[str, Any]], min_sev: str = "info") -> str:
    rules_meta = []
    for rid, m in RULES.items():
        rules_meta.append({
            "id": rid, "name": m["name"],
            "shortDescription": {"text": m["title"]},
            "help": {"text": m["fix"] + ("\nReferences: " + "; ".join(m["refs"]) if m["refs"] else "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m["sev"], "note")},
            "properties": {"category": m["cat"], "security-severity":
                           {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}.get(m["sev"], "1.0")},
        })
    results = []
    for rep in reports:
        for f in _export_findings(rep, min_sev):
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f["source"] or rep["source"]}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            results.append({
                "ruleId": f["id"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (f" — {f['detail']}" if f["detail"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "grade": rep["grade"]["grade"]},
            })
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "OFirewall", "version": __version__,
                                           "informationUri": f"https://{__website__}",
                                           "rules": rules_meta}},
                       "results": results}]}
    return json.dumps(sarif, indent=2)

EXPORTERS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json,
             "csv": report_to_csv, "sarif": report_to_sarif,
    "html": report_to_html,
}
EXT = {"html": ".html", "txt": ".txt", "md": ".md", "json": ".json", "csv": ".csv", "sarif": ".sarif"}
