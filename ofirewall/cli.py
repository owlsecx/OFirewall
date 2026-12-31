from __future__ import annotations

from .view import split_accepted
from .view import document
from .presence import denied_notes
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .presence import path_is_file
from .presence import path_exists
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_all, top_actions
from .colours import set_no_color
from .config import CONFIG
from .demo import demo_rulesets, self_test, write_demo
from .exporters import EXPORTERS
from .formats import FORMATS, parse_text
from .hardening import hardened_template
from .loader import live_capture, load_rulesets
from .meta import __version__, __website__
from .netaddr import parse_addr_list
from .render import render_grade, render_report, render_rule_table
from .rules_catalog import RULES
from .severity import SEVERITIES, sev_at_least, sev_label
from .state_last import render_batch_summary
from .ui import print_header, section

_EPILOG = """examples:
  OFirewall --path /etc/iptables/rules.v4          audit an iptables-save dump
  OFirewall --path ruleset.nft --parser nftables   force a parser
  OFirewall --path /etc/ufw --path /etc/default/ufw
  OFirewall --path /etc/firewalld/zones -g         grade only
  OFirewall --live                                  read-only capture (root)
  OFirewall --path rules.v4 --format sarif -o ofw.sarif
  OFirewall --path rules.v4 --fail-on high          CI gate (exit 2)
  OFirewall --list-rules                            show the check catalog
  OFirewall --demo                                  audit insecure samples + self-test
  OFirewall --baseline nftables --mgmt 10.1.0.0/16 --public 80,443
  sudo iptables-save | OFirewall --path -          read from stdin

exit codes: 0 ok · 1 error · 2 --fail-on / --min-grade threshold hit
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _set_no_color() -> None:
    set_no_color(True)
def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OFirewall", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OFirewall — offline firewall ruleset auditor (iptables / nftables / ufw / "
                    "firewalld). Read-only: never modifies the firewall, no network calls.")
    parser.add_argument("-p", "--path", action="append", metavar="PATH",
                        help="ruleset file or directory ('-' = stdin); repeatable")
    parser.add_argument("--parser", choices=FORMATS, default="auto",
                        help="force input format (default: auto-detect)")
    parser.add_argument("--live", action="store_true",
                        help="read-only capture via nft list ruleset / iptables-save")
    parser.add_argument("--demo", action="store_true", help="audit built-in insecure samples + self-test")
    parser.add_argument("--demo-write", metavar="DIR", help="write demo sample files to DIR")
    parser.add_argument("--list-rules", action="store_true", help="list all checks and exit")
    parser.add_argument("--show-rules", action="store_true", help="print the normalised rule table")
    parser.add_argument("-g", "--grade", action="store_true", help="grade + subscores only")
    parser.add_argument("--format", choices=list(EXPORTERS), help="report format (txt|md|json|csv|sarif)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1],
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], metavar="SEV",
                        help="exit 2 if any finding is at or above SEV")
    parser.add_argument("--min-grade", metavar="G", help="exit 2 if grade is below G")
    parser.add_argument("--trusted", metavar="NETS", help="comma-separated trusted source networks")
    parser.add_argument("--admin-ports", metavar="PORTS", help="extra sensitive ports (comma separated)")
    parser.add_argument("--baseline", choices=["nftables", "iptables", "ufw", "firewalld"],
                        help="print a hardened baseline template and exit")
    parser.add_argument("--mgmt", default="10.0.0.0/8", help="management network for --baseline")
    parser.add_argument("--public", default="80,443", help="public TCP ports for --baseline")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide passed checks and details")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OFirewall {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        _set_no_color()
    if args.trusted:
        nets, bad = parse_addr_list(args.trusted)
        if bad:
            parser.error(f"--trusted: invalid network(s): {', '.join(bad)}")
        CONFIG["trusted_nets"] = args.trusted
    if args.admin_ports:
        CONFIG["extra_admin"] = args.admin_ports
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = "json" if args.json else (args.format or (by_name if by_name in EXPORTERS else ""))
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)

    if args.list_rules:
        if fmt == "json":
            return _emit(json.dumps(RULES, indent=2), args.output)
        for rid, m in RULES.items():
            print(f"{rid}  {m['sev']:<8} {m['cat']:<9} {m['title']}")
        return 0
    if args.baseline:
        try:
            ipaddress.ip_network(args.mgmt, strict=False)
        except ValueError:
            parser.error("--mgmt must be a network, e.g. 10.0.0.0/8")
        ports = [int(p) for p in re.split(r"[,\s]+", args.public) if p.isdigit() and 0 < int(p) < 65536]
        return _emit(hardened_template(args.baseline, ports or [80, 443], args.mgmt), args.output)
    if args.demo_write:
        try:
            for p in write_demo(args.demo_write):
                print(f"[+] {p}", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if not (args.demo or args.path):
            return 0

    rulesets: List[Dict[str, Any]] = []
    if args.demo:
        rulesets.extend(demo_rulesets())
    if args.live:
        cap = live_capture()
        if not cap:
            print("[ERROR] live capture: nft / iptables-save not available", file=sys.stderr)
        for rs in cap:
            if rs["rules"] or rs["chains"]:
                rulesets.append(rs)
            else:
                for w in rs["warnings"]:
                    print(f"[WARN] {w}", file=sys.stderr)
    if args.path:
        file_paths = [p for p in args.path if p != "-"]
        if "-" in args.path:
            data = sys.stdin.read()
            rulesets.append(parse_text(data, "<stdin>", args.parser))
        if file_paths:
            missing = [p for p in file_paths if not path_exists(Path(p).expanduser())]
            for m in missing:
                print(f"[ERROR] not found: {m}", file=sys.stderr)
            if missing and len(missing) == len(file_paths) and "-" not in args.path:
                return 1
            rulesets.extend(load_rulesets([p for p in file_paths if p not in missing], args.parser))
    if not rulesets:
        if args.path:
            print("[ERROR] nothing to audit: no firewall configuration recognised", file=sys.stderr)
            return 1
        if args.live:
            return 1
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    unknown = [rs for rs in rulesets if rs["format"] == "unknown" or (
        rs["format"] in ("iptables", "nftables") and not rs["rules"] and not rs["chains"])]
    for rs in unknown:
        print(f"[ERROR] not graded: {rs['source']} (no firewall rule or chain in it)", file=sys.stderr)
    rulesets = [rs for rs in rulesets if rs not in unknown]
    read = {str(f) for rs in rulesets + unknown for f in [*rs.get("files", []), rs["source"]]}
    for p in args.path or []:           # with several paths the loader leaves such a file out silently
        full = Path(p).expanduser()
        if p != "-" and path_is_file(full) and str(full) not in read:
            print(f"[ERROR] not graded: {p} (no firewall rule or chain in it)", file=sys.stderr)
            unknown.append(p)
    if not rulesets:
        return 1
    reports = audit_all(rulesets)
    if accepted:
        reports = split_accepted(apply_accepted(document(reports), accepted))
    for note in denied_notes():
        print(f"[!] {note}", file=sys.stderr)
    rc = 1 if unknown else 0
    if args.show_rules and not fmt:
        for rs in rulesets:
            print_header(f"Rules — {rs['source']}")
            render_rule_table(rs, 10000)
    if fmt or args.output:
        rc = _emit(EXPORTERS[fmt or "txt"](reports, min_sev), args.output) or rc
    elif args.grade:
        for rep in reports:
            print_header(f"{Path(rep['source']).name}  ({rep['format']})")
            render_grade(rep)
            top = top_actions(rep, 5)
            if top:
                section("Top Priority Fixes")
                for i, x in enumerate(top, 1):
                    print(f"  │ {i}. {sev_label(x['severity'])} {x['title']}")
        if len(reports) > 1:
            render_batch_summary(reports)
    else:
        for rep in reports:
            render_report(rep, min_sev, show_pass=not args.quiet, verbose=not args.quiet)
        if len(reports) > 1:
            render_batch_summary(reports)
    if args.demo:
        sys.stdout.flush()
        good, msgs = self_test()
        for m in msgs:
            print(("[OK]   " if "missing" not in m else "[FAIL] ") + m, file=sys.stderr)
        if not good:
            rc = rc or 1
    if args.fail_on:
        hits = [f for rep in reports for f in rep["findings"]
                if f["severity"] != "pass" and sev_at_least(f["severity"], args.fail_on)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    if args.min_grade:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        want = args.min_grade.upper()
        if want not in order:
            print(f"[ERROR] --min-grade must be one of {', '.join(order)}", file=sys.stderr)
            return 1
        for rep in reports:
            if rep["grade"]["grade"] not in order:
                continue
            if order.index(rep["grade"]["grade"]) < order.index(want):
                print(f"[FAIL] {rep['source']}: grade {rep['grade']['grade']} below {want}",
                      file=sys.stderr)
                rc = 2
    return rc
