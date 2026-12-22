<h1 align="center">🦉 OFirewall</h1>

<p align="center"><b>Offline Firewall Ruleset Auditor</b><br/>
iptables · ip6tables · nftables · ufw · firewalld</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **READ-ONLY.** OFirewall never modifies your firewall and makes no network
> calls — it parses rulesets, analyses them and reports. The optional live
> capture only reads the running ruleset (and needs root to do so).

## 📌 Overview

OFirewall is an **offline firewall ruleset auditor**. It ships tolerant parsers
for **iptables-save / ip6tables-save**, **nft list ruleset** (named sets
included), **ufw** (`user.rules`, `/etc/default/ufw`, `ufw.conf`, `ufw status
verbose`) and **firewalld** (zone XML, `firewalld.conf`, `--list-all`), folds
them into one **normalised rule model** (protocol / address / port / interface /
conntrack state / verdict) and runs cross-framework checks for **exposure,
shadowing, default policy, logging, ordering, loopback, conntrack and IPv6
parity**. It produces a weighted **A+…F grade** with per-category subscores,
**hardening templates** with CIS / NIST references, and reports in **TXT /
Markdown / JSON / CSV / SARIF 2.1.0**.

## 💭 Why I built this

Firewall review is usually a squint-and-grep exercise: dump `iptables-save`,
scroll, and hope you spot the `0.0.0.0/0` accept or the rule shadowed three
lines up. Every framework has its own syntax, so the mistakes hide in different
places. I wanted one auditor that reads all of them, normalises the rules into a
single model, and reasons about rule-space — what's actually reachable, what's
shadowed, what's exposed to the world — then grades it and hands back a fix list
and clean reports for CI, all without ever touching the live firewall.

## ✨ Features

- **Parsers** — iptables / ip6tables, nftables (named sets), ufw, firewalld; format auto-detection + directory scanning
- **Rule model** — normalised proto / addr / port / iface / conntrack / verdict for cross-framework analysis
- **Checks** — ANY/ANY accepts, exposed admin ports (SSH/RDP/VNC/DB/Docker/k8s/SMB/SNMP…), shadowing / redundancy / conflicts, default policy, missing logging, ordering, loopback, conntrack, ICMP/ICMPv6, IPv6 parity, NAT
- **Grade** — weighted A+…F with per-category subscores and top-priority fixes
- **Hardening** — ready-to-review baseline templates (nftables / iptables / ufw / firewalld) with CIS / NIST references
- **Export** — TXT / Markdown / JSON / CSV / SARIF 2.1.0
- **Live** — optional read-only capture (`iptables-save`, `nft list ruleset`); never modifies the firewall
- Built-in insecure demo rulesets + self-test, full CLI mode and an interactive TUI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFirewall.git
cd OFirewall
pip install .           # installs the `OFirewall` command
# or: python3 -m ofirewall
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OFirewall                                      # interactive TUI
OFirewall --path /etc/iptables/rules.v4        # audit an iptables-save dump
OFirewall --path ruleset.nft --parser nftables # force a parser
OFirewall --path /etc/firewalld/zones -g       # grade only
OFirewall --live                               # read-only capture (root)
OFirewall --path rules.v4 --format sarif -o ofw.sarif
OFirewall --path rules.v4 --fail-on high        # CI gate (exit 2)
OFirewall --baseline nftables --mgmt 10.1.0.0/16 --public 80,443
OFirewall --demo                               # audit insecure samples + self-test
sudo iptables-save | OFirewall --path -        # read from stdin
```

## 🗂️ Project layout

A Python package (`ofirewall/`): `colours`, `ui`, `config`, `severity`,
`rules_catalog`, `finding`, `ports_data`, `netaddr`, `portset`, `model`,
`parse_common`, `parse_iptables`, `parse_ufw`, `parse_nft`, `parse_firewalld`,
`formats`, `loader`, `prepare`, `checks`, `grade`, `audit`, `hardening`,
`render`, `exporters`, `demo`, `save_export`, `state_last`, `modules`, `menu`,
`cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFirewall/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
