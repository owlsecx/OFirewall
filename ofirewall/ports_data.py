from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from .config import CONFIG

SENSITIVE_PORTS: Dict[int, Tuple[str, str]] = {
    22: ("SSH", "admin"), 23: ("Telnet", "cleartext"), 21: ("FTP", "cleartext"),
    69: ("TFTP", "cleartext"), 512: ("rexec", "cleartext"), 513: ("rlogin", "cleartext"),
    514: ("rsh/syslog", "cleartext"), 3389: ("RDP", "admin"), 5900: ("VNC", "admin"),
    5901: ("VNC:1", "admin"), 5985: ("WinRM-HTTP", "admin"), 5986: ("WinRM-HTTPS", "admin"),
    10000: ("Webmin", "admin"), 9090: ("Cockpit", "admin"), 2222: ("SSH-alt", "admin"),
    8006: ("Proxmox", "admin"), 2375: ("Docker API (plain)", "db"),
    2376: ("Docker API (TLS)", "admin"), 6443: ("Kubernetes API", "admin"),
    10250: ("kubelet", "db"), 2379: ("etcd client", "db"), 2380: ("etcd peer", "db"),
    3306: ("MySQL/MariaDB", "db"), 5432: ("PostgreSQL", "db"), 1433: ("MSSQL", "db"),
    1521: ("Oracle TNS", "db"), 27017: ("MongoDB", "db"), 6379: ("Redis", "db"),
    9200: ("Elasticsearch", "db"), 9300: ("Elasticsearch transport", "db"),
    11211: ("memcached", "db"), 5984: ("CouchDB", "db"), 9042: ("Cassandra", "db"),
    8086: ("InfluxDB", "db"), 7000: ("Cassandra inter-node", "db"),
    5601: ("Kibana", "admin"), 15672: ("RabbitMQ mgmt", "admin"), 5672: ("AMQP", "db"),
    9092: ("Kafka", "db"), 2181: ("ZooKeeper", "db"), 8500: ("Consul", "admin"),
    445: ("SMB", "infra"), 139: ("NetBIOS-SSN", "infra"), 135: ("MS-RPC", "infra"),
    137: ("NetBIOS-NS", "infra"), 111: ("rpcbind", "infra"), 2049: ("NFS", "infra"),
    161: ("SNMP", "infra"), 162: ("SNMP-trap", "infra"), 873: ("rsync", "infra"),
    389: ("LDAP", "infra"), 636: ("LDAPS", "infra"), 88: ("Kerberos", "infra"),
    623: ("IPMI", "admin"), 1900: ("SSDP/UPnP", "infra"), 5353: ("mDNS", "infra"),
    3000: ("Grafana/dev", "admin"), 8443: ("mgmt-HTTPS", "admin"),
}

NAMED_PORTS: Dict[str, int] = {
    "ssh": 22, "telnet": 23, "ftp": 21, "ftp-data": 20, "smtp": 25, "domain": 53,
    "dns": 53, "http": 80, "www": 80, "https": 443, "pop3": 110, "imap": 143,
    "imaps": 993, "pop3s": 995, "submission": 587, "smtps": 465, "ntp": 123,
    "snmp": 161, "ldap": 389, "ldaps": 636, "microsoft-ds": 445, "netbios-ssn": 139,
    "mysql": 3306, "postgresql": 5432, "postgres": 5432, "ms-sql-s": 1433,
    "rdp": 3389, "ms-wbt-server": 3389, "vnc": 5900, "redis": 6379, "mongodb": 27017,
    "tftp": 69, "rsync": 873, "sunrpc": 111, "nfs": 2049, "bootps": 67, "bootpc": 68,
    "kerberos": 88, "syslog": 514, "openvpn": 1194, "wireguard": 51820,
    "http-alt": 8080, "webcache": 8080, "memcache": 11211, "x11": 6000,
}

# firewalld service name → list of (proto, port-spec)
FIREWALLD_SERVICES: Dict[str, List[Tuple[str, str]]] = {
    "ssh": [("tcp", "22")], "http": [("tcp", "80")], "https": [("tcp", "443")],
    "dns": [("tcp", "53"), ("udp", "53")], "telnet": [("tcp", "23")], "ftp": [("tcp", "21")],
    "tftp": [("udp", "69")], "mysql": [("tcp", "3306")], "postgresql": [("tcp", "5432")],
    "mssql": [("tcp", "1433")], "mongodb": [("tcp", "27017")], "redis": [("tcp", "6379")],
    "rdp": [("tcp", "3389")], "vnc-server": [("tcp", "5900-5903")],
    "samba": [("tcp", "139"), ("tcp", "445"), ("udp", "137"), ("udp", "138")],
    "nfs": [("tcp", "2049")], "rpc-bind": [("tcp", "111"), ("udp", "111")],
    "snmp": [("udp", "161")], "cockpit": [("tcp", "9090")], "dhcpv6-client": [("udp", "546")],
    "dhcp": [("udp", "67")], "ntp": [("udp", "123")], "smtp": [("tcp", "25")],
    "imaps": [("tcp", "993")], "elasticsearch": [("tcp", "9200"), ("tcp", "9300")],
    "kibana": [("tcp", "5601")], "docker-registry": [("tcp", "5000")],
    "kube-apiserver": [("tcp", "6443")], "etcd-client": [("tcp", "2379")],
    "etcd-server": [("tcp", "2380")], "memcache": [("tcp", "11211"), ("udp", "11211")],
    "rsyncd": [("tcp", "873")], "ldap": [("tcp", "389")], "ldaps": [("tcp", "636")],
    "kerberos": [("tcp", "88"), ("udp", "88")], "mdns": [("udp", "5353")],
    "openvpn": [("udp", "1194")], "wireguard": [("udp", "51820")],
    "wbem-https": [("tcp", "5989")], "libvirt": [("tcp", "16509")],
    "ipp-client": [("udp", "631")], "samba-client": [("udp", "137"), ("udp", "138")],
}

# ufw application profile names → port spec
UFW_APPS: Dict[str, List[Tuple[str, str]]] = {
    "openssh": [("tcp", "22")], "ssh": [("tcp", "22")], "apache": [("tcp", "80")],
    "apache full": [("tcp", "80,443")], "apache secure": [("tcp", "443")],
    "nginx http": [("tcp", "80")], "nginx https": [("tcp", "443")],
    "nginx full": [("tcp", "80,443")], "postfix": [("tcp", "25")],
    "samba": [("tcp", "139,445"), ("udp", "137,138")], "cups": [("tcp", "631")],
}

TERMINAL = {"ACCEPT", "DROP", "REJECT"}

def extra_admin_ports() -> Set[int]:
    out: Set[int] = set()
    for tok in re.split(r"[,\s]+", str(CONFIG.get("extra_admin", ""))):
        if tok.isdigit() and 0 < int(tok) < 65536:
            out.add(int(tok))
    return out
