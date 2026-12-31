from __future__ import annotations

import textwrap
from typing import List, Optional

def hardened_template(kind: str = "nftables", public_tcp: Optional[List[int]] = None,
                      mgmt_net: str = "10.0.0.0/8") -> str:
    public_tcp = public_tcp or [80, 443]
    pt = ", ".join(str(p) for p in public_tcp)
    if kind == "iptables":
        lines = ["*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]",
                 "-A INPUT -i lo -j ACCEPT",
                 "-A INPUT -s 127.0.0.0/8 ! -i lo -j DROP",
                 "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                 "-A INPUT -m conntrack --ctstate INVALID -j DROP",
                 "-A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/sec -j ACCEPT",
                 "-A INPUT -p icmp --icmp-type destination-unreachable -j ACCEPT",
                 f"-A INPUT -p tcp -s {mgmt_net} --dport 22 -m conntrack --ctstate NEW "
                 f"-m limit --limit 6/min -m comment --comment \"ssh from mgmt\" -j ACCEPT",
                 f"-A INPUT -p tcp -m multiport --dports {pt.replace(' ', '')} "
                 f"-m comment --comment \"public web\" -j ACCEPT",
                 "-A INPUT -m limit --limit 5/min -j LOG --log-prefix \"OFW-DROP \" --log-level 4",
                 "COMMIT"]
        return "\n".join(lines) + "\n"
    if kind == "ufw":
        return "\n".join([
            "ufw --force reset", "ufw default deny incoming", "ufw default allow outgoing",
            "ufw default deny routed", "sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw",
            f"ufw limit from {mgmt_net} to any port 22 proto tcp comment 'ssh from mgmt'",
            *[f"ufw allow {p}/tcp comment 'public'" for p in public_tcp],
            "ufw logging low", "ufw enable"]) + "\n"
    if kind == "firewalld":
        return "\n".join([
            "firewall-cmd --set-default-zone=public",
            "firewall-cmd --permanent --zone=public --set-target=default",
            "firewall-cmd --permanent --zone=public --remove-service=ssh",
            *[f"firewall-cmd --permanent --zone=public --add-port={p}/tcp" for p in public_tcp],
            f"firewall-cmd --permanent --zone=internal --add-source={mgmt_net}",
            "firewall-cmd --permanent --zone=internal --add-service=ssh",
            "firewall-cmd --set-log-denied=unicast",
            "sed -i 's/^AllowZoneDrifting=.*/AllowZoneDrifting=no/' /etc/firewalld/firewalld.conf",
            "firewall-cmd --reload"]) + "\n"
    return textwrap.dedent(f"""\
        #!/usr/sbin/nft -f
        # OFirewall hardened baseline — review before applying!
        flush ruleset
        table inet filter {{
            set mgmt_v4 {{ type ipv4_addr; flags interval; elements = {{ {mgmt_net} }} }}
            chain input {{
                type filter hook input priority filter; policy drop;
                iif "lo" accept
                ip saddr 127.0.0.0/8 iif != "lo" drop
                ct state established,related accept
                ct state invalid drop
                meta l4proto icmp icmp type {{ echo-request, destination-unreachable, time-exceeded }} limit rate 10/second accept
                meta l4proto ipv6-icmp icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept
                tcp dport 22 ip saddr @mgmt_v4 ct state new limit rate 6/minute accept comment "ssh from mgmt"
                tcp dport {{ {pt} }} accept comment "public services"
                limit rate 5/minute log prefix "OFW-DROP " level warn
            }}
            chain forward {{
                type filter hook forward priority filter; policy drop;
            }}
            chain output {{
                type filter hook output priority filter; policy accept;
            }}
        }}
        """)
