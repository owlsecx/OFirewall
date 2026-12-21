from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .model import add_chain, add_rule, new_rule, new_ruleset
from .netaddr import parse_addr_list
from .parse_common import _parse_state
from .portset import parse_ports

def _nft_tokens(line: str) -> List[str]:
    """Tokenise an nft rule; keeps { a, b } groups and quoted strings intact."""
    toks: List[str] = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c.isspace():
            i += 1; continue
        if c == "{":
            depth, j = 1, i + 1
            while j < n and depth:
                if line[j] == "{":
                    depth += 1
                elif line[j] == "}":
                    depth -= 1
                j += 1
            toks.append(line[i:j]); i = j; continue
        if c == '"':
            j = line.find('"', i + 1)
            j = n if j < 0 else j + 1
            toks.append(line[i:j]); i = j; continue
        j = i
        while j < n and not line[j].isspace() and line[j] not in "{":
            j += 1
        toks.append(line[i:j]); i = j
    return toks

def _nft_resolve(tok: str, rs: Dict[str, Any], table_key: Tuple[str, str]) -> str:
    if tok.startswith("@"):
        s = rs["sets"].get((table_key[0], table_key[1], tok[1:]))
        if s is not None:
            return ",".join(s) if s else "__empty__"
        return "__unknownset__"
    return tok.strip("{}")

_NFT_VERDICTS = {"accept": "ACCEPT", "drop": "DROP", "reject": "REJECT", "return": "RETURN",
                 "queue": "QUEUE", "continue": "CONTINUE", "masquerade": "MASQUERADE",
                 "snat": "SNAT", "dnat": "DNAT", "redirect": "REDIRECT", "notrack": "NOTRACK"}

def parse_nft_rule(toks: List[str], rs: Dict[str, Any], fam: str, table: str, chain: str,
                   lineno: int, raw: str) -> Dict[str, Any]:
    r = new_rule(family=fam, table=table, chain=chain, line=lineno, raw=raw.strip())
    tk = (fam, table)
    i, n = 0, len(toks)
    while i < n:
        t = toks[i]
        nx = toks[i + 1] if i + 1 < n else ""
        neg = False
        def take(k: int = 2) -> Tuple[str, bool]:
            nonlocal i
            v = toks[i + k] if i + k < n else ""
            ng = False
            if v == "!=":
                ng = True
                v = toks[i + k + 1] if i + k + 1 < n else ""
                i += 1
            elif v == "==":
                v = toks[i + k + 1] if i + k + 1 < n else ""
                i += 1
            i += k + 1
            return v, ng
        if t in ("ip", "ip6") and nx in ("saddr", "daddr"):
            v, neg = take()
            v = _nft_resolve(v, rs, tk)
            nets, bad = parse_addr_list(v) if v not in ("__empty__", "__unknownset__") else ([], [v])
            key = "src" if nx == "saddr" else "dst"
            r[key] = nets
            if neg:
                r["neg"].add(key)
            if bad:
                r["extras"].append(f"{key}:" + ",".join(bad))
            if t == "ip6" and fam == "inet":
                r["l3"] = "ipv6"
            elif t == "ip" and fam == "inet":
                r["l3"] = "ipv4"
            continue
        if t in ("ip", "ip6") and nx in ("protocol", "nexthdr"):
            v, neg = take()
            r["proto"] = v.strip("{}").strip().replace("ipv6-icmp", "icmpv6") or None
            if neg:
                r["neg"].add("proto")
            if r["proto"] in ("icmp", "ipv6-icmp", "icmpv6"):
                r["icmp"] = True
            continue
        if t in ("tcp", "udp", "th", "sctp", "udplite") and nx in ("dport", "sport"):
            v, neg = take()
            v = _nft_resolve(v, rs, tk)
            ps, bad = parse_ports(v) if v not in ("__empty__", "__unknownset__") else ([], [v])
            key = "dport" if nx == "dport" else "sport"
            r[key] = ps
            if t in ("tcp", "udp", "sctp", "udplite"):
                r["proto"] = t
            if neg:
                r["neg"].add(key)
            if bad:
                r["extras"].append(f"{key}:" + ",".join(bad))
            continue
        if t in ("tcp", "udp") and nx == "flags":
            v, _ = take(); r["extras"].append("tcpflags:" + v); continue
        if t == "meta" and nx in ("l4proto", "nfproto", "iifname", "oifname", "iif", "oif",
                                  "mark", "pkttype", "skuid", "skgid", "protocol"):
            v, neg = take()
            if nx == "l4proto":
                vv = v.strip("{}").strip()
                r["proto"] = (vv if vv != "ipv6-icmp" else "icmpv6") if "," not in vv else None
                if "," in vv:
                    r["extras"].append("l4proto:" + vv)
                if vv in ("icmp", "ipv6-icmp", "icmpv6"):
                    r["icmp"] = True
                if neg:
                    r["neg"].add("proto")
            elif nx in ("iifname", "iif"):
                r["iif"] = v.strip('"')
                if neg:
                    r["neg"].add("iif")
            elif nx in ("oifname", "oif"):
                r["oif"] = v.strip('"')
                if neg:
                    r["neg"].add("oif")
            elif nx == "nfproto":
                r["l3"] = "ipv6" if "6" in v else "ipv4"
            else:
                r["extras"].append(f"meta:{nx}={v}")
            continue
        if t in ("iifname", "iif", "oifname", "oif"):
            v, neg = take(1)
            key = "iif" if t.startswith("i") else "oif"
            r[key] = v.strip('"').replace("*", "+")
            if neg:
                r["neg"].add(key)
            continue
        if t == "ct" and nx in ("state", "status", "direction", "mark", "zone", "count"):
            v, neg = take()
            if nx == "state":
                r["state"] = _parse_state(v)
                if neg:
                    r["neg"].add("state")
            elif nx == "count":
                r["limit"] = True
            else:
                r["extras"].append(f"ct:{nx}={v}")
            continue
        if t in ("icmp", "icmpv6") and nx in ("type", "code"):
            v, _ = take()
            r["proto"] = t; r["icmp"] = True
            r["extras"].append(f"{t}-{nx}:{v}")
            continue
        if t == "limit":
            r["limit"] = True
            j = i + 1
            while j < n and toks[j] not in _NFT_VERDICTS and toks[j] not in ("log", "counter", "jump", "goto", "comment"):
                j += 1
            i = j; continue
        if t == "log":
            r["log"] = True
            j = i + 1
            while j < n and toks[j] in ("prefix", "level", "group", "flags", "snaplen",
                                         "queue-threshold"):
                j += 2
            i = j
            if not r["action"]:
                r["action"] = "LOG"
            continue
        if t == "counter":
            i += 1
            if i + 3 < n + 1 and i < n and toks[i] == "packets":
                try:
                    r["counters"] = (int(toks[i + 1]), int(toks[i + 3]))
                except (ValueError, IndexError):
                    pass
                i += 4
            continue
        if t == "comment":
            r["comment"] = nx.strip('"'); i += 2; continue
        if t in ("jump", "goto"):
            r["action"] = "JUMP" if t == "jump" else "GOTO"
            r["target"] = nx; i += 2; continue
        if t in _NFT_VERDICTS:
            r["action"] = _NFT_VERDICTS[t]
            i += 1
            if t in ("dnat", "snat", "redirect"):
                rest = toks[i:]
                if rest and rest[0] in ("ip", "ip6"):
                    rest = rest[1:]
                if rest and rest[0] == "to":
                    r["nat_to"] = rest[1] if len(rest) > 1 else ""
                break
            if t == "reject":
                while i < n and toks[i] in ("with", "icmp", "icmpv6", "icmpx", "tcp", "type", "reset",
                                            "port-unreachable", "admin-prohibited", "host-unreachable"):
                    i += 1
            continue
        if t in ("vmap", "map"):
            r["extras"].append("vmap"); i += 2; continue
        r["extras"].append("tok:" + t)
        i += 1
    if r["action"] == "LOG":
        r["log"] = True
    return r

def parse_nft(text: str, source: str) -> Dict[str, Any]:
    rs = new_ruleset(source, "nftables")
    fam, table, chain = "inet", "", ""
    stack: List[str] = []
    lines = text.splitlines()
    i = 0
    pending_set: Optional[Tuple[str, str, str]] = None
    set_buf = ""
    while i < len(lines):
        raw = lines[i]
        lineno = i + 1
        i += 1
        line = re.sub(r"\s*#\s*handle\s+\d+\s*$", "", raw).strip()
        if not line or line.startswith("#") or \
                re.match(r"^(flush|define|include|add|delete|list)\b", line):
            continue
        try:
            if pending_set is not None:
                set_buf += " " + line
                if set_buf.count("{") <= set_buf.count("}"):
                    m = re.search(r"elements\s*=\s*\{([^}]*)\}", set_buf)
                    elems = [e.strip() for e in (m.group(1).split(",") if m else []) if e.strip()]
                    rs["sets"][pending_set] = [re.sub(r"\s+(timeout|expires)\s+\S+", "", e) for e in elems]
                    pending_set = None
                    stack.pop() if stack else None
                continue
            m = re.match(r"^table\s+(ip|ip6|inet|arp|bridge|netdev)\s+(\S+)\s*\{?", line)
            if m:
                fam = {"ip": "ipv4", "ip6": "ipv6"}.get(m.group(1), m.group(1))
                table = m.group(2)
                rs["families"].add(fam)
                stack.append("table"); continue
            m = re.match(r"^(set|map)\s+(\S+)\s*\{(.*)$", line)
            if m and stack and stack[-1] == "table":
                key = (fam, table, m.group(2))
                body = "{" + m.group(3)
                stack.append("set")
                if body.count("{") <= body.count("}"):
                    me = re.search(r"elements\s*=\s*\{([^}]*)\}", body)
                    rs["sets"][key] = [e.strip() for e in (me.group(1).split(",") if me else []) if e.strip()]
                    stack.pop()
                else:
                    pending_set, set_buf = key, body
                continue
            m = re.match(r"^(chain|flowtable)\s+(\S+)\s*\{", line)
            if m:
                chain = m.group(2)
                stack.append(m.group(1))
                if m.group(1) == "chain":
                    add_chain(rs, fam, table, chain)
                continue
            if line == "}":
                if stack:
                    k = stack.pop()
                    if k == "chain":
                        chain = ""
                continue
            if stack and stack[-1] == "chain":
                m = re.match(r"^type\s+(\w+)\s+hook\s+(\w+)(?:\s+device\s+\S+)?\s+priority\s+([^;]+);"
                             r"(?:\s*policy\s+(\w+)\s*;)?", line)
                if m:
                    ch = add_chain(rs, fam, table, chain, m.group(4), m.group(2))
                    ch["ctype"] = m.group(1)
                    ch["priority"] = m.group(3).strip()
                    if not m.group(4):
                        ch["policy"] = "ACCEPT"
                        ch["implicit_policy"] = True
                    continue
                m = re.match(r"^policy\s+(\w+)\s*;", line)
                if m:
                    add_chain(rs, fam, table, chain, m.group(1)); continue
                if line.startswith(("comment ", "devices ", "flags ")):
                    continue
                r = parse_nft_rule(_nft_tokens(line), rs, fam, table, chain, lineno, raw)
                add_rule(rs, r)
                continue
            if stack and stack[-1] in ("set", "flowtable"):
                continue
            if line.endswith("{"):
                stack.append("block"); continue
            rs["warnings"].append(f"{source}:{lineno}: unrecognised nft line")
        except Exception as e:
            rs["warnings"].append(f"{source}:{lineno}: parse error ({e.__class__.__name__})")
    return rs
