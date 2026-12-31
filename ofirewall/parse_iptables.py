from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .model import add_chain, add_rule, new_rule, new_ruleset
from .netaddr import parse_addr_list
from .parse_common import _parse_state, _split_args
from .portset import parse_ports

def parse_iptables_rule(args: List[str], rs: Dict[str, Any], family: str, table: str,
                        lineno: int, raw: str) -> Optional[Dict[str, Any]]:
    """Parse the tokens after '-A' into a normalised rule. Never raises."""
    if len(args) < 1:
        return None
    r = new_rule(family=family, table=table, chain=args[0], line=lineno, raw=raw.strip())
    i = 1
    neg_next = False
    modules: List[str] = []
    n = len(args)

    def val() -> str:
        nonlocal i
        i += 1
        return args[i] if i < n else ""

    while i < n:
        a = args[i]
        if a == "!":
            neg_next = True; i += 1; continue
        neg = neg_next
        neg_next = False
        if a in ("-p", "--protocol"):
            v = val().lower()
            if v in ("all", "0"):
                v = ""
            if neg:
                r["neg"].add("proto")
            r["proto"] = v or None
            if v in ("icmp", "ipv6-icmp", "icmpv6", "1", "58"):
                r["icmp"] = True
                r["proto"] = "icmpv6" if v in ("ipv6-icmp", "icmpv6", "58") else "icmp"
        elif a in ("-s", "--source", "--src"):
            nets, bad = parse_addr_list(val())
            if neg:
                r["neg"].add("src")
            r["src"] = nets
            if bad:
                r["extras"].append("src:" + ",".join(bad))
        elif a in ("-d", "--destination", "--dst"):
            nets, bad = parse_addr_list(val())
            if neg:
                r["neg"].add("dst")
            r["dst"] = nets
            if bad:
                r["extras"].append("dst:" + ",".join(bad))
        elif a in ("-i", "--in-interface"):
            r["iif"] = val()
            if neg:
                r["neg"].add("iif")
        elif a in ("-o", "--out-interface"):
            r["oif"] = val()
            if neg:
                r["neg"].add("oif")
        elif a in ("--dport", "--destination-port", "--dports", "--destination-ports"):
            p, bad = parse_ports(val())
            r["dport"] = p
            if neg:
                r["neg"].add("dport")
            if bad:
                r["extras"].append("dport:" + ",".join(bad))
        elif a in ("--sport", "--source-port", "--sports", "--source-ports"):
            p, bad = parse_ports(val())
            r["sport"] = p
            if neg:
                r["neg"].add("sport")
            if bad:
                r["extras"].append("sport:" + ",".join(bad))
        elif a in ("-m", "--match"):
            mod = val().lower()
            modules.append(mod)
            if mod == "state":
                r["deprecated_state"] = True
        elif a in ("--state", "--ctstate"):
            st = _parse_state(val())
            if neg:
                r["neg"].add("state")
            r["state"] = st
        elif a in ("--limit", "--limit-burst", "--hashlimit", "--hashlimit-upto",
                   "--hashlimit-above", "--connlimit-above", "--hashlimit-name",
                   "--hashlimit-mode", "--hashlimit-burst", "--hashlimit-htable-expire",
                   "--connlimit-mask", "--seconds", "--hitcount", "--name"):
            val(); r["limit"] = True
        elif a in ("--rcheck", "--update", "--set", "--rttl", "--remove"):
            r["limit"] = True
        elif a == "--comment":
            r["comment"] = val()
        elif a in ("-j", "--jump", "-g", "--goto"):
            t = val()
            tu = t.upper()
            if tu in ("ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "NFLOG", "QUEUE",
                      "NFQUEUE", "MASQUERADE", "SNAT", "DNAT", "REDIRECT", "MARK",
                      "CONNMARK", "TCPMSS", "NOTRACK", "CT", "ULOG", "AUDIT", "TRACE",
                      "CHECKSUM", "TOS", "DSCP", "TTL", "HL", "SET", "CLASSIFY", "TEE"):
                r["action"] = tu
                if tu in ("LOG", "NFLOG", "ULOG"):
                    r["log"] = True
            else:
                r["action"] = "GOTO" if a in ("-g", "--goto") else "JUMP"
                r["target"] = t
        elif a in ("--to-destination", "--to-source", "--to-ports", "--to"):
            r["nat_to"] = val()
        elif a in ("--log-prefix", "--log-level", "--reject-with", "--nflog-prefix",
                   "--nflog-group", "--set-mark", "--set-xmark", "--clamp-mss-to-pmtu",
                   "--queue-num", "--log-uid", "--log-tcp-options", "--log-ip-options",
                   "--log-tcp-sequence", "--random", "--persistent", "--queue-bypass",
                   "--zone", "--notrack", "--mask", "--set-mss"):
            if a not in ("--clamp-mss-to-pmtu", "--log-uid", "--log-tcp-options",
                         "--log-ip-options", "--log-tcp-sequence", "--random",
                         "--persistent", "--queue-bypass", "--notrack"):
                val()
        elif a in ("--icmp-type", "--icmpv6-type"):
            r["extras"].append("icmp-type:" + val())
        elif a in ("-c", "--set-counters"):
            pk = val(); by = val()
            try:
                r["counters"] = (int(pk), int(by))
            except ValueError:
                pass
        elif a.startswith("--"):
            # unknown match option — record so the rule is never treated as "broad"
            opt = a
            nxt = args[i + 1] if i + 1 < n else ""
            if nxt and not nxt.startswith("-") and nxt != "!":
                opt += "=" + val()
            r["extras"].append(("!" if neg else "") + opt)
        elif a.startswith("-") and len(a) == 2:
            r["extras"].append(a + "=" + val())
        else:
            rs["warnings"].append(f"{rs['source']}:{lineno}: unexpected token '{a}'")
        i += 1
    if "addrtype" in modules or "set" in modules or "iprange" in modules or "mac" in modules:
        if not r["extras"]:
            r["extras"].append("module:" + ",".join(modules))
    if r["comment"].startswith("ufw-"):
        r["comment"] = ""
    return r

def _detect_family_ipt(text: str) -> str:
    if "ip6tables-save" in text[:400]:
        return "ipv6"
    v6 = len(re.findall(r"\s-[sd]\s+[0-9a-fA-F]*:[0-9a-fA-F:]*", text))
    v4 = len(re.findall(r"\s-[sd]\s+\d+\.\d+\.\d+\.\d+", text))
    if "ipv6-icmp" in text or "icmpv6" in text:
        v6 += 3
    return "ipv6" if v6 > v4 else "ipv4"

def parse_iptables(text: str, source: str, fmt: str = "iptables",
                   rs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Parse iptables-save / ip6tables-save output (multi-dump aware)."""
    rs = rs or new_ruleset(source, fmt)
    table = "filter"
    family = _detect_family_ipt(text)
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            low = line.lower()
            if "generated by ip6tables-save" in low:
                family = "ipv6"
            elif "generated by iptables-save" in low:
                family = "ipv4"
            continue
        try:
            if line.startswith("*"):
                table = line[1:].strip() or "filter"
                continue
            if line == "COMMIT":
                continue
            if line.startswith(":"):
                parts = line[1:].split()
                if parts:
                    pol = parts[1] if len(parts) > 1 and parts[1] != "-" else None
                    add_chain(rs, family, table, parts[0], pol)
                continue
            if line.startswith("[") and "]" in line:
                line = line.split("]", 1)[1].strip()
            args = _split_args(line)
            if args and Path(args[0]).name.startswith(("iptables", "ip6tables")):
                if Path(args[0]).name.startswith("ip6"):
                    family = "ipv6"
                args, table = args[1:], "filter"
                if "-t" in args:
                    k = args.index("-t")
                    if k + 1 < len(args):
                        table = args[k + 1]
                    del args[k:k + 2]
            if not args:
                continue
            op = args[0]
            if op in ("-A", "--append", "-I", "--insert"):
                body = args[1:]
                if op in ("-I", "--insert") and len(body) > 1 and body[1].isdigit():
                    body = [body[0]] + body[2:]
                r = parse_iptables_rule(body, rs, family, table, lineno, raw)
                if r:
                    add_rule(rs, r)
            elif op in ("-N", "--new-chain") and len(args) > 1:
                add_chain(rs, family, table, args[1])
            elif op in ("-P", "--policy") and len(args) > 2:
                add_chain(rs, family, table, args[1], args[2])
            else:
                rs["warnings"].append(f"{source}:{lineno}: unrecognised line")
        except Exception as e:  # tolerant: never crash on bad input
            rs["warnings"].append(f"{source}:{lineno}: parse error ({e.__class__.__name__})")
    return rs
