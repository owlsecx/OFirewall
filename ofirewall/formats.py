from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .model import new_ruleset
from .parse_firewalld import parse_firewalld_conf, parse_firewalld_listall, parse_firewalld_xml
from .parse_iptables import parse_iptables
from .parse_nft import parse_nft
from .parse_ufw import parse_ufw_conf, parse_ufw_rules, parse_ufw_status

FORMATS = ["auto", "iptables", "nftables", "ufw", "ufw-status", "ufw-conf",
           "firewalld", "firewalld-conf", "firewalld-list"]

def detect_format(text: str, name: str = "") -> str:
    t = text[:20000]
    low = t.lower()
    nm = name.lower()
    if nm.endswith(".xml") or re.search(r"<\s*zone[\s>]", t):
        return "firewalld"
    if "defaultzone=" in low or "logdenied=" in low or "firewallbackend=" in low:
        return "firewalld-conf"
    if "### tuple ###" in low or "ufw-user-input" in low or "ufw6-user-input" in low:
        return "ufw"
    if re.search(r"^status:\s*(active|inactive)", low, re.M):
        return "ufw-status"
    if "default_input_policy" in low or re.search(r"^\s*(enabled|loglevel)\s*=", low, re.M):
        return "ufw-conf"
    if re.search(r"^\s*table\s+(ip|ip6|inet|arp|bridge|netdev)\s+\S+\s*\{", t, re.M):
        return "nftables"
    if re.search(r"^\*(filter|nat|mangle|raw|security)\s*$", t, re.M) or \
       re.search(r"^:(INPUT|FORWARD|OUTPUT)\s+(ACCEPT|DROP)", t, re.M) or \
       re.search(r"^(-A|iptables|ip6tables)\s", t, re.M):
        return "iptables"
    if re.search(r"^\S+( \(active\))?\s*\n\s+target:", t, re.M):
        return "firewalld-list"
    return "unknown"

_FRAMEWORK = {"iptables": "iptables", "nftables": "nftables", "ufw": "ufw", "ufw-status": "ufw",
              "ufw-conf": "ufw", "firewalld": "firewalld", "firewalld-conf": "firewalld",
              "firewalld-list": "firewalld"}

def parse_text(text: str, source: str, fmt: str = "auto",
               rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Dispatch to the right parser. Never raises."""
    text = (text or "").replace("\r\n", "\n").replace("\x00", "")
    f = detect_format(text, source) if fmt in ("auto", "", None) else fmt
    try:
        if f == "iptables":
            return parse_iptables(text, source, "iptables", rs)
        if f == "nftables":
            return parse_nft(text, source)
        if f == "ufw":
            return parse_ufw_rules(text, source, rs)
        if f == "ufw-status":
            return parse_ufw_status(text, source, rs)
        if f == "ufw-conf":
            return parse_ufw_conf(text, source, rs)
        if f == "firewalld":
            return parse_firewalld_xml(text, source, rs)
        if f == "firewalld-conf":
            return parse_firewalld_conf(text, source, rs)
        if f == "firewalld-list":
            return parse_firewalld_listall(text, source, rs)
    except Exception as e:
        out = rs or new_ruleset(source, f)
        out["warnings"].append(f"{source}: parser crashed safely ({e.__class__.__name__}: {e})")
        return out
    out = rs or new_ruleset(source, "unknown")
    out["warnings"].append(f"{source}: could not detect firewall format")
    return out
