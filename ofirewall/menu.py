from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .meta import __website__
from .modules import module_about, module_audit_file, module_catalog, module_demo, module_export_last, module_harden, module_live, module_paste, module_rules_view, module_scan_system, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit File / Dir",    "iptables-save, nft, ufw, firewalld dumps"),
    ("2",  C.GREEN,   "Live Capture",        "read-only iptables-save / nft list ruleset"),
    ("3",  C.GREEN,   "Scan System Configs", "/etc/iptables, nftables.conf, ufw, firewalld"),
    ("4",  C.CYAN,    "Paste Ruleset",       "analyse pasted output"),
    ("5",  C.CYAN,    "Rule Table",          "normalised view of parsed rules"),
    ("6",  C.MAGENTA, "Hardened Baseline",   "generate nft / iptables / ufw / firewalld"),
    ("7",  C.MAGENTA, "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("8",  C.BLUE,    "Check Catalog",       "all OFW-xxx checks"),
    ("9",  C.BLUE,    "Demo & Self-test",    "insecure sample rulesets"),
    ("S",  C.YELLOW,  "Settings",            "severity filter, trusted nets ..."),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_audit_file, "2": module_live, "3": module_scan_system, "4": module_paste,
    "5": module_rules_view, "6": module_harden, "7": module_export_last, "8": module_catalog,
    "9": module_demo, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
