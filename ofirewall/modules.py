from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .state_last import _without_accepted
from .presence import path_exists
import ipaddress
import re
import shutil
from pathlib import Path
from typing import Any, List

from .audit import audit_all
from .colours import C, color
from .config import CONFIG, _APP_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import demo_rulesets, self_test, write_demo
from .formats import detect_format, parse_text
from .hardening import hardened_template
from .loader import live_capture
from .meta import __author__, __version__, __website__
from .netaddr import parse_addr_list
from .render import render_rule_table
from .rules_catalog import RULES
from .save_export import offer_clipboard, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, sev_label
from .state_last import _COMMON_PATHS, _LAST, _ask_paths, _audit_paths, _remember, _show, render_batch_summary
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

def module_audit_file() -> None:
    print_header("Audit Ruleset File / Directory")
    paths = _ask_paths()
    if not paths:
        err("No path entered."); return
    reps = _audit_paths(paths)
    if reps:
        _show(reps)
        offer_export(reps)

def module_live() -> None:
    print_header("Live Read-Only Capture")
    info("Runs only: nft list ruleset · iptables-save · ip6tables-save (read-only).")
    info("Nothing is modified. Root is usually required to read the ruleset.")
    avail = [c for c in ("nft", "iptables-save", "ip6tables-save") if shutil.which(c)]
    if not avail:
        err("None of nft / iptables-save / ip6tables-save are installed."); return
    ok("Available: " + ", ".join(avail))
    if not confirm("Capture now?", True):
        return
    rss = spinner_run(live_capture, label="capturing")
    if not rss:
        warn("No ruleset captured."); return
    for rs in rss:
        for w in rs["warnings"][:3]:
            warn(w)
    rss = [r for r in rss if r["rules"] or r["chains"]]
    if not rss:
        return
    reps = _without_accepted(audit_all(rss))
    _remember(rss, reps)
    _show(reps)
    offer_export(reps, "live")

def module_scan_system() -> None:
    print_header("Scan Standard Config Locations (read-only)")
    found = [p for p in _COMMON_PATHS if path_exists(Path(p))]
    if not found:
        warn("No standard firewall config files found: " + ", ".join(_COMMON_PATHS[:4]) + " …")
        return
    for k, p in enumerate(found, 1):
        print(progress_bar(k, len(found), 24, p))
    reps = _audit_paths(found)
    if reps:
        _show(reps, verbose=False)
        offer_export(reps, "system")

def module_paste() -> None:
    print_header("Paste Ruleset")
    hint("Paste iptables-save / nft / ufw status output, then a line with only 'EOF'.")
    lines: List[str] = []
    while True:
        try:
            ln = input()
        except EOFError:
            break
        if ln.strip() == "EOF":
            break
        lines.append(ln)
    text = "\n".join(lines)
    if not text.strip():
        err("Nothing pasted."); return
    fmt = detect_format(text)
    info(f"Detected format: {fmt}")
    rs = parse_text(text, "<pasted>")
    if rs["format"] == "unknown":
        err("Not graded: no firewall rule or chain in it.")
        return
    reps = _without_accepted(audit_all([rs]))
    _remember([rs], reps)
    _show(reps)
    offer_export(reps, "pasted")

def module_rules_view() -> None:
    print_header("Normalised Rule Table")
    if not _LAST["rulesets"]:
        paths = _ask_paths()
        if not paths:
            return
        _audit_paths(paths)
    for rs in _LAST["rulesets"]:
        section(f"{rs['source']}  ({rs['format']})")
        render_rule_table(rs)

def module_harden() -> None:
    print_header("Hardened Baseline Generator")
    opts = {"1": "nftables (inet)", "2": "iptables-restore", "3": "ufw commands", "4": "firewalld commands"}
    ch = menu_choice(opts, "Target")
    if not ch:
        return
    kind = {"1": "nftables", "2": "iptables", "3": "ufw", "4": "firewalld"}[ch]
    pub = ask("Public TCP ports (comma separated)", "80,443")
    ports = [int(p) for p in re.split(r"[,\s]+", pub) if p.isdigit() and 0 < int(p) < 65536]
    mg = ask("Management network for SSH", "10.0.0.0/8")
    try:
        ipaddress.ip_network(mg, strict=False)
    except ValueError:
        err("Invalid network."); return
    text = hardened_template(kind, ports or [80, 443], mg)
    section("Generated baseline (review before applying — OFirewall never applies it)")
    for ln in text.splitlines():
        print("  │ " + color(ln, C.CYAN))
    offer_clipboard(text)
    offer_save(text, f"ofirewall-baseline-{kind}" + (".nft" if kind == "nftables" else ".sh" if kind in ("ufw", "firewalld") else ".rules"))

def module_catalog() -> None:
    print_header("Check Catalog")
    list_rules_table()

def list_rules_table() -> None:
    rows = [[rid, sev_label(m["sev"]), CATEGORIES[m["cat"]][0], m["title"]] for rid, m in RULES.items()]
    table(["id", "severity", "category", "title"], rows, 70)

def module_demo() -> None:
    print_header("Demo — Intentionally Insecure Rulesets")
    info("Auditing built-in samples (iptables, nftables, ufw, firewalld, hardened).")
    rss = demo_rulesets()
    reps = _without_accepted(audit_all(rss))
    _remember(rss, reps)
    render_batch_summary(reps)
    good, msgs = self_test()
    section("Self-test")
    for m in msgs:
        (ok if "missing" not in m else err)(m)
    ok("Self-test passed.") if good else err("Self-test FAILED.")
    if confirm("Show full report for each sample?", False):
        _show(reps)
    if confirm("Write sample files to a folder?", False):
        d = ask("Directory", str(Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser() / "demo"))
        try:
            for p in write_demo(d):
                ok(str(p))
        except OSError as e:
            err(f"Cannot write: {e}")

def module_export_last() -> None:
    print_header("Export Last Report")
    if not _LAST["reports"]:
        warn("Nothing to export yet."); return
    offer_export(_LAST["reports"])

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OFirewall; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ofirewall-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<15} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k == "min_severity":
                    if v.lower() not in SEVERITIES[:-1]:
                        raise ValueError("one of " + ", ".join(SEVERITIES[:-1]))
                    nv: Any = v.lower()
                elif isinstance(cur, float):
                    nv = float(v)
                    if not 1 <= nv <= 120:
                        raise ValueError("timeout must be 1–120s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "trusted_nets" and v.strip():
                    nets, bad = parse_addr_list(v)
                    if bad:
                        raise ValueError("bad network(s): " + ", ".join(bad))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OFirewall")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info("License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Grading model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * (w // 2), C.CYAN)} {w}")
    print()
    hint("Critical findings cap the grade at E (≥3 → F); ≥3 high findings cap it at D.")
    hint("OFirewall is strictly read-only: it never changes the live firewall and makes "
         "no network connections.")
    hint(f"{len(RULES)} checks across {len(CATEGORIES)} categories.")
