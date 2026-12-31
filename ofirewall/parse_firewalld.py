from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .model import add_chain, add_rule, new_rule, new_ruleset
from .netaddr import AnyNet, parse_addr_list
from .parse_ufw import _kv_file
from .ports_data import FIREWALLD_SERVICES
from .portset import parse_ports

def _fwd_zone_rules(rs: Dict[str, Any], zone: str, target: str, services: List[str],
                    ports: List[Tuple[str, str]], sources: List[str], ifaces: List[str],
                    rich: List[Dict[str, Any]], lineno: int, source_file: str,
                    masquerade: bool, fwd_ports: List[Dict[str, str]]) -> None:
    chain = f"zone-{zone}"
    for fam in ("ipv4", "ipv6"):
        ch = add_chain(rs, fam, "filter", chain)
        ch["hook"] = "input"
        ch["zone"] = zone
        ch["zone_target"] = target
        ch["policy"] = {"ACCEPT": "ACCEPT", "DROP": "DROP", "%%REJECT%%": "REJECT",
                        "REJECT": "REJECT"}.get(target.upper(), "REJECT")
    src_nets: Optional[List[AnyNet]] = None
    if sources:
        src_nets, _ = parse_addr_list(",".join(sources))
    iif = ifaces[0] if len(ifaces) == 1 else None
    rs["meta"].setdefault("firewalld", {}).setdefault("zones", {})[zone] = {
        "target": target, "services": services, "ports": [f"{p}/{pr}" for pr, p in ports],
        "sources": sources, "interfaces": ifaces, "masquerade": masquerade,
        "forward_ports": fwd_ports, "file": source_file}
    for svc in services:
        specs = FIREWALLD_SERVICES.get(svc.lower())
        if specs is None:
            r = new_rule(chain=chain, family="ipv4", line=lineno, raw=f"service {svc}",
                         action="ACCEPT", src=src_nets, iif=iif, comment=f"service:{svc}")
            r["extras"].append("service:" + svc)
            add_rule(rs, r); continue
        for pr, pt in specs:
            r = new_rule(chain=chain, family="ipv4", line=lineno, raw=f"<service name=\"{svc}\"/>",
                         proto=pr, action="ACCEPT", src=src_nets, iif=iif, comment=f"service:{svc}")
            r["dport"], _ = parse_ports(pt)
            add_rule(rs, r)
    for pr, pt in ports:
        r = new_rule(chain=chain, family="ipv4", line=lineno, raw=f"<port protocol=\"{pr}\" port=\"{pt}\"/>",
                     proto=pr, action="ACCEPT", src=src_nets, iif=iif, comment="port")
        r["dport"], _ = parse_ports(pt)
        add_rule(rs, r)
    for rr in rich:
        r = new_rule(chain=chain, family=rr.get("family") or "ipv4", line=lineno, raw=rr.get("raw", "rich rule"),
                     proto=rr.get("proto"), action=rr.get("action", "ACCEPT"), iif=iif,
                     log=rr.get("log", False), limit=rr.get("limit", False))
        if rr.get("src"):
            r["src"], bad = parse_addr_list(rr["src"])
            if rr.get("src_neg"):
                r["neg"].add("src")
        else:
            r["src"] = src_nets
        if rr.get("port"):
            r["dport"], _ = parse_ports(rr["port"])
        if rr.get("service"):
            specs = FIREWALLD_SERVICES.get(rr["service"].lower(), [])
            if specs:
                r["proto"] = specs[0][0]
                r["dport"], _ = parse_ports(",".join(p for _, p in specs))
            else:
                r["extras"].append("service:" + rr["service"])
        add_rule(rs, r)
    for fp in fwd_ports:
        r = new_rule(chain="PREROUTING", table="nat", family="ipv4", line=lineno,
                     raw=f"forward-port {fp}", proto=fp.get("protocol"), action="DNAT",
                     src=src_nets, nat_to=f"{fp.get('to-addr','')}:{fp.get('to-port') or fp.get('port','')}")
        r["dport"], _ = parse_ports(fp.get("port", ""))
        add_chain(rs, "ipv4", "nat", "PREROUTING", None, "prerouting")
        add_rule(rs, r)
    if masquerade:
        add_chain(rs, "ipv4", "nat", "POSTROUTING", None, "postrouting")
        add_rule(rs, new_rule(chain="POSTROUTING", table="nat", line=lineno,
                              raw="<masquerade/>", action="MASQUERADE"))

def parse_firewalld_xml(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rs = rs or new_ruleset(source, "firewalld")
    try:
        root = ET.fromstring(text.strip().encode("utf-8"))
    except ET.ParseError as e:
        rs["warnings"].append(f"{source}: XML parse error ({e})")
        return rs
    if root.tag != "zone":
        rs["warnings"].append(f"{source}: root element <{root.tag}> is not <zone> (skipped)")
        return rs
    zone = Path(source).stem if source and not source.startswith("<") else root.findtext("short") or "zone"
    target = root.get("target", "default")
    services = [e.get("name", "") for e in root.findall("service") if e.get("name")]
    ports = [(e.get("protocol", "tcp"), e.get("port", "")) for e in root.findall("port")]
    sources = [e.get("address", "") for e in root.findall("source") if e.get("address")]
    ifaces = [e.get("name", "") for e in root.findall("interface") if e.get("name")]
    fwd = [dict(e.attrib) for e in root.findall("forward-port")]
    rich: List[Dict[str, Any]] = []
    for rule in root.findall("rule"):
        rr: Dict[str, Any] = {"family": {"ipv4": "ipv4", "ipv6": "ipv6"}.get(rule.get("family", ""), "ipv4")}
        s = rule.find("source")
        if s is not None:
            rr["src"] = s.get("address") or ""
            rr["src_neg"] = s.get("invert", "false") == "true"
        p = rule.find("port")
        if p is not None:
            rr["port"] = p.get("port"); rr["proto"] = p.get("protocol")
        sv = rule.find("service")
        if sv is not None:
            rr["service"] = sv.get("name", "")
        rr["log"] = rule.find("log") is not None
        for tag, act in (("accept", "ACCEPT"), ("drop", "DROP"), ("reject", "REJECT")):
            el = rule.find(tag)
            if el is not None:
                rr["action"] = act
                if el.find("limit") is not None:
                    rr["limit"] = True
        if "action" not in rr:
            rr["action"] = "LOG" if rr["log"] else "ACCEPT"
        rr["raw"] = ET.tostring(rule, encoding="unicode").strip()[:200]
        rich.append(rr)
    _fwd_zone_rules(rs, zone, target, services, ports, sources, ifaces, rich, 1, source,
                    root.find("masquerade") is not None, fwd)
    return rs

def parse_firewalld_conf(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    rs = rs or new_ruleset(source, "firewalld")
    kv = _kv_file(text)
    rs["meta"].setdefault("firewalld", {}).setdefault("conf", {}).update(kv)
    return rs

def parse_firewalld_listall(text: str, source: str, rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Parse one or more `firewall-cmd --list-all[-zones]` blocks."""
    rs = rs or new_ruleset(source, "firewalld")
    blocks: List[Tuple[str, Dict[str, str], int]] = []
    cur: Optional[Tuple[str, Dict[str, str], int]] = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        if not raw.startswith((" ", "\t")):
            name = raw.strip().split()[0]
            cur = (name, {"_active": "active" in raw}, lineno)  # type: ignore[dict-item]
            blocks.append(cur)
            continue
        if cur is None:
            continue
        k, _, v = raw.strip().partition(":")
        cur[1][k.strip().lower()] = v.strip()
    for name, kv, lineno in blocks:
        try:
            services = kv.get("services", "").split()
            ports = []
            for p in kv.get("ports", "").split():
                pt, _, pr = p.partition("/")
                ports.append((pr or "tcp", pt))
            rich: List[Dict[str, Any]] = []
            for rl in re.split(r"\n|(?=rule )", kv.get("rich rules", "")):
                rl = rl.strip()
                if not rl.startswith("rule"):
                    continue
                rr: Dict[str, Any] = {"raw": rl, "family": "ipv6" if 'family="ipv6"' in rl else "ipv4"}
                m = re.search(r'source\s+(not\s+)?address="([^"]+)"', rl)
                if m:
                    rr["src"] = m.group(2); rr["src_neg"] = bool(m.group(1))
                m = re.search(r'port\s+port="([^"]+)"\s+protocol="(\w+)"', rl)
                if m:
                    rr["port"], rr["proto"] = m.group(1), m.group(2)
                m = re.search(r'service\s+name="([^"]+)"', rl)
                if m:
                    rr["service"] = m.group(1)
                rr["log"] = " log" in rl
                rr["limit"] = "limit value" in rl
                rr["action"] = "DROP" if " drop" in rl else "REJECT" if " reject" in rl else "ACCEPT"
                rich.append(rr)
            fwd = []
            for fp in kv.get("forward-ports", "").split():
                d = dict(x.split("=", 1) for x in fp.split(":") if "=" in x)
                d["to-addr"] = d.pop("toaddr", ""); d["to-port"] = d.pop("toport", "")
                d["protocol"] = d.pop("proto", "tcp")
                fwd.append(d)
            _fwd_zone_rules(rs, name, kv.get("target", "default"), services, ports,
                            kv.get("sources", "").split(), kv.get("interfaces", "").split(),
                            rich, lineno, source, kv.get("masquerade", "no").lower() == "yes", fwd)
        except Exception as e:
            rs["warnings"].append(f"{source}:{lineno}: parse error ({e.__class__.__name__})")
    return rs
