from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .model import _HOOKS, add_chain, add_rule, new_rule, new_ruleset
from .netaddr import parse_addr_list
from .parse_iptables import parse_iptables
from .ports_data import UFW_APPS
from .portset import parse_ports

def _kv_file(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip().strip("\"'")
    return out

def parse_ufw_conf(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """/etc/default/ufw and /etc/ufw/ufw.conf."""
    rs = rs or new_ruleset(source, "ufw")
    kv = _kv_file(text)
    meta = rs["meta"].setdefault("ufw", {})
    for k, v in kv.items():
        meta[k.upper()] = v
    pol_map = {"DEFAULT_INPUT_POLICY": "INPUT", "DEFAULT_FORWARD_POLICY": "FORWARD",
               "DEFAULT_OUTPUT_POLICY": "OUTPUT"}
    for k, ch in pol_map.items():
        if k in kv:
            v = kv[k].upper()
            v = "ACCEPT" if v in ("ACCEPT", "ALLOW") else ("REJECT" if v == "REJECT" else "DROP")
            for fam in ("ipv4",) + (("ipv6",) if kv.get("IPV6", meta.get("IPV6", "yes")).lower() == "yes" else ()):
                add_chain(rs, fam, "filter", ch, v, _HOOKS[ch])
    return rs

def parse_ufw_status(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Parse `ufw status verbose|numbered` output into rules on ufw-user-input."""
    rs = rs or new_ruleset(source, "ufw")
    meta = rs["meta"].setdefault("ufw", {})
    in_table = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        s = line.strip()
        if not s:
            continue
        try:
            low = s.lower()
            if low.startswith("status:"):
                meta["ENABLED"] = "yes" if "active" in low and "inactive" not in low else "no"
                continue
            if low.startswith("logging:"):
                lvl = low.split(":", 1)[1].strip()
                meta["LOGLEVEL"] = "off" if lvl.startswith("off") else lvl.split()[0].strip("()")
                continue
            if low.startswith("default:"):
                for m in re.finditer(r"(allow|deny|reject|disabled)\s*\((incoming|outgoing|routed)\)", low):
                    act, direc = m.group(1), m.group(2)
                    ch = {"incoming": "INPUT", "outgoing": "OUTPUT", "routed": "FORWARD"}[direc]
                    if act == "disabled":
                        meta["ROUTED_DISABLED"] = "yes"; act = "deny"
                    pol = {"allow": "ACCEPT", "deny": "DROP", "reject": "REJECT"}[act]
                    for fam in ("ipv4", "ipv6"):
                        add_chain(rs, fam, "filter", ch, pol, _HOOKS[ch])
                continue
            if re.match(r"^to\s+action\s+from", low):
                in_table = True; continue
            if set(s) <= set("- "):
                continue
            if not in_table:
                continue
            s2 = re.sub(r"^\[\s*\d+\]\s*", "", s)
            m = re.match(r"^(?P<to>.+?)\s{2,}(?P<act>(ALLOW|DENY|REJECT|LIMIT)(\s+(IN|OUT|FWD))?)\s{2,}"
                         r"(?P<frm>.+?)(\s+#\s*(?P<cmt>.*))?$", s2)
            if not m:
                rs["warnings"].append(f"{source}:{lineno}: unrecognised ufw status row")
                continue
            to, act, frm = m.group("to").strip(), m.group("act").split(), m.group("frm").strip()
            v6 = "(v6)" in to or "(v6)" in frm
            to = to.replace("(v6)", "").strip()
            frm = frm.replace("(v6)", "").strip()
            direction = act[1] if len(act) > 1 else "IN"
            chain = {"IN": "ufw-user-input", "OUT": "ufw-user-output", "FWD": "ufw-user-forward"}[direction]
            fam = "ipv6" if v6 else "ipv4"
            hook = {"IN": "input", "OUT": "output", "FWD": "forward"}[direction]
            ch = add_chain(rs, fam, "filter", chain)
            ch["hook"] = hook
            verdict = {"ALLOW": "ACCEPT", "DENY": "DROP", "REJECT": "REJECT", "LIMIT": "ACCEPT"}[act[0]]
            proto: Optional[str] = None
            dst_txt, port_txt = "", ""
            tm = re.match(r"^(?:(?P<addr>[0-9a-fA-F:.\/]+)\s+)?(?P<port>[\w,:\-]+)(?:/(?P<pr>tcp|udp))?"
                          r"(?:\s+on\s+(?P<ifc>\S+))?$", to)
            iif = None
            if to.lower().startswith("anywhere"):
                rest = to[8:].strip()
                mi = re.match(r"on\s+(\S+)", rest)
                iif = mi.group(1) if mi else None
            elif to.lower() in [k for k in UFW_APPS]:
                specs = UFW_APPS[to.lower()]
                for pr, pt in specs:
                    r = new_rule(family=fam, chain=chain, line=lineno, raw=raw.strip(), proto=pr,
                                 action=verdict, limit=act[0] == "LIMIT", comment=m.group("cmt") or "")
                    r["dport"], _ = parse_ports(pt)
                    r["src"], _ = parse_addr_list(frm)
                    add_rule(rs, r)
                continue
            elif tm:
                dst_txt = tm.group("addr") or ""
                port_txt = tm.group("port") or ""
                proto = tm.group("pr")
                iif = tm.group("ifc")
                if re.match(r"^[0-9a-fA-F:.]+(/\d+)?$", port_txt) and ("." in port_txt or "::" in port_txt):
                    dst_txt, port_txt = port_txt, ""
            r = new_rule(family=fam, chain=chain, line=lineno, raw=raw.strip(), proto=proto,
                         action=verdict, limit=act[0] == "LIMIT", iif=iif,
                         comment=m.group("cmt") or "")
            if port_txt:
                r["dport"], bad = parse_ports(port_txt)
                if bad:
                    r["extras"].append("app:" + port_txt)
            if dst_txt:
                r["dst"], _ = parse_addr_list(dst_txt)
            fm = re.match(r"^(\S+)(?:\s+(\d[\d,:]*)/?(tcp|udp)?)?", frm)
            if fm and fm.group(1).lower() != "anywhere":
                r["src"], bad = parse_addr_list(fm.group(1))
                if bad:
                    r["extras"].append("src:" + ",".join(bad))
            add_rule(rs, r)
        except Exception as e:
            rs["warnings"].append(f"{source}:{lineno}: parse error ({e.__class__.__name__})")
    for key, ch in rs["chains"].items():
        if ch["name"].startswith("ufw-user-") and ch["hook"] is None:
            ch["hook"] = ch["name"].split("-")[-1]
    return rs

def parse_ufw_rules(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """ufw user.rules / user6.rules (iptables-restore syntax with ### tuple ### comments)."""
    rs = rs or new_ruleset(source, "ufw")
    fam = "ipv6" if ("ufw6-" in text or "user6" in source) else "ipv4"
    shadow_text = text.replace("ufw6-", "ufw-") if fam == "ipv6" else text
    tmp = new_ruleset(source, "ufw")
    parse_iptables("# Generated by " + ("ip6tables-save\n" if fam == "ipv6" else "iptables-save\n")
                   + shadow_text, source, "ufw", tmp)
    for (f, t, name), ch in tmp["chains"].items():
        nc = add_chain(rs, f, t, name, ch["policy"])
        if name.startswith("ufw-user-"):
            nc["hook"] = {"input": "input", "output": "output", "forward": "forward"}.get(
                name.replace("ufw-user-", ""), None)
    for r in tmp["rules"]:
        r["line"] = max(0, r["line"] - 1)
        add_rule(rs, r)
    rs["warnings"].extend(tmp["warnings"])
    rs["meta"].setdefault("ufw", {})["HAS_USER_RULES"] = "yes"
    return rs
