from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .finding import finding
from .model import describe_rule, rule_covers, rule_matches_all, rule_overlaps, rule_signature
from .netaddr import AnyNet, _LOOP_V4, is_private_only, is_world, nets_cover, nets_str, parse_addr_list
from .ports_data import SENSITIVE_PORTS, TERMINAL
from .portset import ports_contain, ports_span, ports_str, sensitive_in
from .prepare import effective_rules

def _trusted_nets() -> Optional[List[AnyNet]]:
    raw = str(CONFIG.get("trusted_nets", "")).strip()
    if not raw:
        return []
    nets, _ = parse_addr_list(raw)
    return nets or []

def _is_loopback_rule(r: Dict[str, Any]) -> bool:
    return (r["iif"] == "lo" and "iif" not in r["neg"]) or \
           (r["src"] is not None and r["src"] and all(n.is_loopback for n in r["src"])
            and "src" not in r["neg"])

def _established_only(r: Dict[str, Any]) -> bool:
    return r["state"] is not None and "state" not in r["neg"] and \
        r["state"] <= {"ESTABLISHED", "RELATED", "UNTRACKED"}

def check_exposure(rs: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    trusted = _trusted_nets()
    wide = int(CONFIG.get("wide_range", 1000))
    eff = effective_rules(rs)
    ssh_limited = any(r["limit"] and ports_contain(r["dport"], 22) and r["dport"] is not None
                      for r in eff)
    for r in eff:
        if r["action"] != "ACCEPT" or r["hook"] not in ("input", "forward") or not r.get("filter"):
            continue
        if _is_loopback_rule(r) or _established_only(r):
            continue
        world = is_world(r["src"]) or "src" in r["neg"]
        if not world and trusted and r["src"] and nets_cover(trusted, r["src"]):
            continue
        where = f"{r['hook'].upper()} {describe_rule(r)}"
        if world and r["proto"] is None and r["dport"] is None and r["dst"] is None \
                and not r["extras"] and r["state"] is None and not r["limit"]:
            iface = f" on interface {r['iif']}" if r["iif"] else ""
            out.append(finding("OFW-001", rule=r,
                               detail=f"Accepts every protocol/port from any source{iface}: {where}"))
            continue
        if not world:
            if is_private_only(r["src"]) and r["proto"] is None and r["dport"] is None \
                    and any(n.prefixlen <= 12 for n in r["src"] if n.version == 4):
                out.append(finding("OFW-069", rule=r,
                                   detail=f"Whole private range trusted: {nets_str(r['src'])} ({where})"))
            continue
        if r["dport"] is None and r["proto"] in ("tcp", "udp", "sctp") and not r["extras"]:
            out.append(finding("OFW-005", rule=r,
                               detail=f"All {r['proto'].upper()} ports open to the world: {where}"))
            continue
        if r["dport"] is None:
            continue
        span = ports_span(r["dport"])
        if span > wide:
            out.append(finding("OFW-004", rule=r,
                               detail=f"{span} ports ({ports_str(r['dport'])}) open to any source"))
        hits = sensitive_in(r["dport"], r["proto"]) if span <= max(wide, 64) else []
        for port, name, cls in hits:
            if cls == "db":
                fid, sev = "OFW-003", ""
            elif cls == "cleartext":
                fid, sev = "OFW-008", ""
            elif cls == "infra":
                fid, sev = "OFW-002", "medium" if port in (389, 636, 88, 5353, 1900) else "high"
            else:
                fid, sev = "OFW-002", ""
            if fid == "OFW-002" and (r["limit"] or (port == 22 and ssh_limited)):
                sev = "medium"
            out.append(finding(fid, rule=r, severity=sev,
                               title=f"{name} ({port}/{r['proto'] or 'any'}) open to any source",
                               detail=f"{where}" + (" — rate limited" if r["limit"] else "")))
        if ports_contain(r["dport"], 22) and not r["limit"] and not ssh_limited \
                and r["proto"] in (None, "tcp"):
            out.append(finding("OFW-007", rule=r, detail=where))
    for r in rs["rules"]:
        if r["action"] == "DNAT" or (r["action"] == "REDIRECT" and r["hook"] == "prerouting"):
            if "src" in r["neg"] or not is_world(r["src"]):
                continue
            to_port = None
            m = re.search(r":(\d+)(?:-\d+)?$", r["nat_to"] or "")
            if m:
                to_port = int(m.group(1))
            cands = sensitive_in(r["dport"], r["proto"]) if r["dport"] is not None and \
                ports_span(r["dport"]) <= 64 else []
            if to_port and to_port in SENSITIVE_PORTS:
                cands.append((to_port, SENSITIVE_PORTS[to_port][0], SENSITIVE_PORTS[to_port][1]))
            if cands:
                names = ", ".join(sorted({f"{n}({p})" for p, n, _ in cands}))
                out.append(finding("OFW-006", rule=r,
                                   detail=f"Published via DNAT → {r['nat_to'] or '?'}: {names}"))
    return out

def check_policy(rs: Dict[str, Any], groups: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fw = rs["format"]
    ufw = rs["meta"].get("ufw", {})
    if fw == "ufw" and ufw.get("ENABLED", "").lower() == "no":
        if rs["rules"]:
            out.append(finding("OFW-067", source=rs["source"],
                               detail=f"{len(rs['rules'])} rule(s) defined but ufw is inactive"))
        out.append(finding("OFW-013", source=rs["source"], detail="ufw ENABLED=no / Status: inactive"))
    if not rs["chains"] and fw not in ("firewalld",):
        out.append(finding("OFW-013", source=rs["source"],
                           detail="No chains or rules were found in the input"))
        return out
    if fw in ("iptables", "nftables") and not groups["input"]:
        out.append(finding("OFW-013", source=rs["source"],
                           detail="No filter chain is attached to the input hook"))
    ids = {"input": "OFW-010", "forward": "OFW-011", "output": "OFW-012"}
    for hook, fid in ids.items():
        for g in groups[hook]:
            label = f"{g['family']}" + (f" zone={g['zone']}" if g["zone"] else "")
            if g["effective"] == "ACCEPT":
                if fw == "firewalld" and hook == "input":
                    continue
                if hook == "forward" and fw == "ufw" and ufw.get("ROUTED_DISABLED") == "yes":
                    continue
                accepts = sum(1 for r in g["flow"] if r["action"] == "ACCEPT")
                drops = sum(1 for r in g["flow"] if r["action"] in ("DROP", "REJECT"))
                sev = ""
                if hook == "forward" and not g["flow"] and fw == "nftables":
                    sev = "medium"
                ch0 = g["chains"][0]
                out.append(finding(fid, source=rs["source"], severity=sev,
                                   evidence=f"chain {ch0['name']} policy {ch0['policy'] or 'ACCEPT'}",
                                   detail=f"[{label}] effective default ACCEPT "
                                          f"({accepts} accept / {drops} deny rules, no catch-all deny)"))
            elif g["effective"] == "UNKNOWN" and hook == "input" and fw == "ufw":
                out.append(finding("OFW-010", source=rs["source"], severity="info",
                                   title="ufw default input policy unknown",
                                   detail="Provide /etc/default/ufw or `ufw status verbose` "
                                          "to confirm the default policy."))
    if fw == "firewalld":
        zones = rs["meta"].get("firewalld", {}).get("zones", {})
        conf = rs["meta"].get("firewalld", {}).get("conf", {})
        default_zone = conf.get("DefaultZone", "public")
        for name, z in zones.items():
            bound = bool(z["interfaces"] or z["sources"]) or name == default_zone
            if z["target"].upper() == "ACCEPT" or (name == "trusted" and bound):
                if not bound and z["target"].upper() != "ACCEPT":
                    continue
                out.append(finding("OFW-014", source=z["file"],
                                   severity="critical" if (name == default_zone or not z["sources"]) and bound else "",
                                   detail=f"zone '{name}' target={z['target']} "
                                          f"interfaces={','.join(z['interfaces']) or '-'} "
                                          f"sources={','.join(z['sources']) or '-'}"
                                          + (" (DEFAULT ZONE)" if name == default_zone else "")))
        if conf.get("AllowZoneDrifting", "no").lower() == "yes":
            out.append(finding("OFW-016", source=rs["source"], evidence="AllowZoneDrifting=yes"))
        if not zones and not conf:
            out.append(finding("OFW-013", source=rs["source"], severity="info",
                               title="No firewalld zones found", detail="Only partial firewalld data."))
    return out

def check_shadowing(rs: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cap = int(CONFIG.get("max_pair_rules", 1500))
    for ch in rs["chains"].values():
        rules = ch["rules"]
        if len(rules) < 2:
            continue
        if len(rules) > cap:
            out.append(finding("OFW-065", source=rs["source"], severity="info",
                               title=f"Chain {ch['name']} too large for pairwise analysis",
                               detail=f"{len(rules)} rules > max_pair_rules={cap}; shadow check skipped"))
            continue
        catchall: Optional[Dict[str, Any]] = None
        after_catch: List[Dict[str, Any]] = []
        conflicts = 0
        sigs: Dict[str, Dict[str, Any]] = {}
        for j, b in enumerate(rules):
            if catchall is not None:
                after_catch.append(b); continue
            sig = rule_signature(b)
            if sig in sigs:
                out.append(finding("OFW-024", rule=b,
                                   detail=f"Duplicate of line {sigs[sig]['line']}: {describe_rule(b)}"))
                continue
            sigs[sig] = b
            if b["action"] in TERMINAL:
                hit = False
                for a in rules[:j]:
                    if a["action"] not in TERMINAL:
                        continue
                    if rule_covers(a, b):
                        hit = True
                        if a["action"] == b["action"]:
                            out.append(finding("OFW-021", rule=b,
                                               detail=f"{describe_rule(b)} is covered by line "
                                                      f"{a['line']}: {describe_rule(a)}"))
                        elif a["action"] == "ACCEPT":
                            out.append(finding("OFW-036", rule=b,
                                               detail=f"{describe_rule(b)} never matches — line "
                                                      f"{a['line']} accepts first: {describe_rule(a)}"))
                        else:
                            out.append(finding("OFW-020", rule=b,
                                               detail=f"{describe_rule(b)} shadowed by line "
                                                      f"{a['line']}: {describe_rule(a)}"))
                        break
                if not hit and conflicts < 25:
                    for a in rules[:j]:
                        if a["action"] in TERMINAL and a["action"] != b["action"] and \
                                not a["extras"] and not b["extras"] and \
                                (a["action"] == "ACCEPT") != (b["action"] == "ACCEPT") and \
                                not rule_matches_all(b) and rule_overlaps(a, b) and \
                                not rule_covers(b, a) and a["dport"] is not None and b["dport"] is not None:
                            out.append(finding("OFW-022", rule=b,
                                               detail=f"{describe_rule(b)} overlaps line {a['line']} "
                                                      f"({describe_rule(a)}) with opposite verdict"))
                            conflicts += 1
                            break
                if rule_matches_all(b) and j < len(rules) - 1:
                    catchall = b
        if after_catch:
            first = after_catch[0]
            out.append(finding("OFW-023", rule=first,
                               detail=f"{len(after_catch)} rule(s) in {ch['name']} after catch-all "
                                      f"'{catchall['action']}' on line {catchall['line']}"))  # type: ignore[index]
    return out

def check_ordering(rs: Dict[str, Any], groups: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fw = rs["format"]
    if fw in ("iptables", "nftables"):
        for g in groups["input"]:
            if g["effective"] not in ("DROP", "REJECT"):
                continue
            flow = [r for r in g["flow"] if r["action"] != "JUMP"]
            label = f"[{g['family']}] {g['chains'][0]['name']}"
            est = [k for k, r in enumerate(flow) if r["action"] == "ACCEPT" and r["state"]
                   and "ESTABLISHED" in r["state"] and "state" not in r["neg"]]
            if not est:
                out.append(finding("OFW-030", source=rs["source"],
                                   detail=f"{label}: return traffic for outbound connections will be dropped"))
            elif est[0] > 8 and len(flow) > 12:
                out.append(finding("OFW-031", rule=flow[est[0]],
                                   detail=f"{label}: conntrack accept is rule #{est[0]+1} of {len(flow)}"))
            if not any(r["state"] and "INVALID" in r["state"] and r["action"] in ("DROP", "REJECT")
                       for r in flow):
                out.append(finding("OFW-032", source=rs["source"], detail=label))
            if not any(r["action"] == "ACCEPT" and r["iif"] == "lo" and "iif" not in r["neg"]
                       for r in flow):
                out.append(finding("OFW-033", source=rs["source"], detail=label))
            if g["family"] in ("ipv4", "inet") and not any(
                    r["action"] in ("DROP", "REJECT") and r["src"] and
                    all(n.version == 4 and n.subnet_of(_LOOP_V4) for n in r["src"]) for r in flow):
                out.append(finding("OFW-034", source=rs["source"], detail=label))
    dep = [r for r in rs["rules"] if r.get("deprecated_state")]
    if dep:
        out.append(finding("OFW-035", rule=dep[0], detail=f"{len(dep)} rule(s) use '-m state'"))
    return out

def check_logging(rs: Dict[str, Any], groups: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fw = rs["format"]
    if fw in ("iptables", "nftables"):
        for g in groups["input"]:
            if g["effective"] in ("DROP", "REJECT") and not any(r["log"] for r in g["flow"]):
                out.append(finding("OFW-040", source=rs["source"],
                                   detail=f"[{g['family']}] {g['chains'][0]['name']}: "
                                          f"no LOG/log rule before the default deny"))
    nolim = [r for r in rs["rules"] if r["log"] and not r["limit"]]
    if nolim:
        out.append(finding("OFW-041", rule=nolim[0], detail=f"{len(nolim)} unlimited log rule(s)"))
    if fw == "ufw":
        lvl = rs["meta"].get("ufw", {}).get("LOGLEVEL")
        if lvl is not None and lvl.lower() == "off":
            out.append(finding("OFW-042", source=rs["source"], evidence="LOGLEVEL=off"))
    if fw == "firewalld":
        conf = rs["meta"].get("firewalld", {}).get("conf")
        if conf is not None and conf.get("LogDenied", "off").lower() == "off":
            out.append(finding("OFW-043", source=rs["source"],
                               evidence=f"LogDenied={conf.get('LogDenied', '(unset → off)')}"))
    return out

def check_ipv6_icmp(rs: Dict[str, Any], groups: Dict[str, List[Dict[str, Any]]],
                    ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fw = rs["format"]
    fams = rs["families"]
    if fw == "iptables" and fams and fams <= {"ipv4"} and not ctx.get("has_v6"):
        if rs["rules"]:
            out.append(finding("OFW-050", source=rs["source"],
                               detail="Only an IPv4 (iptables-save) dump was supplied; supply "
                                      "ip6tables-save output to audit IPv6."))
    if fw == "nftables" and fams and fams <= {"ipv4"} and not ctx.get("has_v6"):
        out.append(finding("OFW-050", source=rs["source"],
                           detail="Only 'table ip' found; consider 'table inet' to cover IPv6."))
    if fw == "ufw" and rs["meta"].get("ufw", {}).get("IPV6", "yes").lower() == "no":
        out.append(finding("OFW-053", source=rs["source"], evidence="IPV6=no"))
    for r in rs["rules"]:
        if r["hook"] != "input" or r["action"] not in ("DROP", "REJECT") or not r["icmp"]:
            continue
        if any(e.startswith(("icmp-type", "icmp-", "icmpv6-")) for e in r["extras"]):
            continue
        if r["proto"] == "icmpv6":
            out.append(finding("OFW-051", rule=r, detail=describe_rule(r)))
        elif r["src"] is None:
            out.append(finding("OFW-052", rule=r, detail=describe_rule(r)))
    if fw in ("iptables", "nftables"):
        for g in groups["input"]:
            if g["family"] in ("ipv6", "inet") and g["effective"] in ("DROP", "REJECT"):
                if not any(r["action"] == "ACCEPT" and (r["proto"] in ("icmpv6", "ipv6-icmp") or
                           any("icmpv6" in e or "ipv6-icmp" in e for e in r["extras"]))
                           for r in g["flow"]):
                    out.append(finding("OFW-051", source=rs["source"],
                                       detail=f"[{g['family']}] default deny with no ICMPv6 accept "
                                              f"(NDP neighbour/router solicitation will fail)"))
    return out

def check_hygiene(rs: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    fw = rs["format"]
    for r in rs["rules"]:
        if r["action"] in ("JUMP", "GOTO") and r["target"] and \
                (r["family"], r["table"], r["target"]) not in rs["chains"]:
            if fw == "ufw" and r["target"].startswith(("ufw-", "ufw6-")):
                continue
            out.append(finding("OFW-060", rule=r, detail=f"target chain '{r['target']}' not defined"))
    if fw in ("iptables", "nftables"):
        for ch in rs["chains"].values():
            if ch["builtin"] or ch["hook"]:
                continue
            if ch["name"].startswith(("DOCKER", "KUBE-", "f2b-", "cali-", "CNI-", "ufw", "LIBVIRT")):
                continue
            if ch["refs"] == 0 and fw == "iptables":
                out.append(finding("OFW-061", source=rs["source"],
                                   detail=f"{ch['family']}/{ch['table']} chain '{ch['name']}' "
                                          f"({len(ch['rules'])} rules) is never referenced"))
            elif ch["refs"] > 0 and not ch["rules"]:
                out.append(finding("OFW-068", source=rs["source"],
                                   detail=f"chain '{ch['name']}' referenced {ch['refs']}× but empty"))
        acc = [r for r in rs["rules"] if r["action"] == "ACCEPT" and r["hook"] == "input"
               and not r["comment"] and not _is_loopback_rule(r) and not _established_only(r)]
        if len(acc) >= 3:
            out.append(finding("OFW-062", rule=acc[0], detail=f"{len(acc)} accept rule(s) without comments"))
    if any(n.startswith("DOCKER") for (_, _, n) in rs["chains"]):
        out.append(finding("OFW-064", source=rs["source"],
                           detail="Containers published with -p are reachable even if INPUT denies them."))
    if len(rs["rules"]) > 300:
        out.append(finding("OFW-065", source=rs["source"], detail=f"{len(rs['rules'])} rules"))
    for r in rs["rules"]:
        if r["action"] in ("MASQUERADE", "SNAT") and r["oif"] is None and r["src"] is None:
            out.append(finding("OFW-066", rule=r, detail=describe_rule(r)))
    if rs["warnings"]:
        out.append(finding("OFW-063", source=rs["source"],
                           detail=f"{len(rs['warnings'])} line(s) skipped; first: {rs['warnings'][0]}"))
    return out
