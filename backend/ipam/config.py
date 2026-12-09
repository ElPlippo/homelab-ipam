"""Zentrale Pfade und Konstanten. Werte koennen per Umgebungsvariable ueberschrieben werden."""
import os

def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)

DATA_DIR = _env("IPAM_DATA_DIR", "/var/lib/ipam")
DB_PATH = _env("IPAM_DB", f"{DATA_DIR}/ipam.db")
BACKUP_DIR = _env("IPAM_BACKUP_DIR", f"{DATA_DIR}/backups")
RPZ_CACHE_DIR = f"{DATA_DIR}/rpz"
FRONTEND_DIST = _env("IPAM_FRONTEND", "/opt/ipam/frontend/dist")

# BIND
BIND_MAIN_CONF = "/etc/bind/named.conf"
BIND_CONF_DIR = "/etc/bind/ipam"
BIND_KEYS_FILE = f"{BIND_CONF_DIR}/keys.conf"
BIND_ZONE_DIR = "/var/lib/bind/ipam"
RNDC_KEY = "/etc/bind/rndc.key"
BIND_LOG_DIR = "/var/log/named"
QUERY_LOG = f"{BIND_LOG_DIR}/query.log"
RPZ_LOG = f"{BIND_LOG_DIR}/rpz.log"
BIND_STATS_URL = "http://127.0.0.1:8053/json/v1"
RPZ_ZONE = "rpz.ipam"
TSIG_IPAM = "ipam-key"
TSIG_KEA = "kea-ddns"
DNS_SERVER = "127.0.0.1"

# Kea
KEA_SOCKETS = {
    "dhcp4": "/run/kea/kea4-ctrl-socket",
    "dhcp6": "/run/kea/kea6-ctrl-socket",
    "d2": "/run/kea/kea-ddns-ctrl-socket",
}
KEA_D2_PORT = 53001
KEA_TSIG_FILE = "/etc/kea/kea-ddns.tsig"

# dnsdist (lokaler DoH-Client)
DNSDIST_CONF_DIR = "/etc/dnsdist/ipam"
DNSDIST_BASE_PORT = 5300

HELPER = ["sudo", "-n", "/usr/local/sbin/ipam-helper"]
# Laufzeitumgebung: "systemd" (normale Installation) oder "docker" (Dienste unter supervisord)
RUNTIME = "docker" if os.path.exists("/.dockerenv") or os.environ.get("IPAM_RUNTIME") == "docker" else "systemd"
SUPERVISOR_LOG_DIR = "/var/log/ipam-services"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

SESSION_HOURS = 12
SERVICES = {
    "named": "BIND (DNS)",
    "dnsdist": "dnsdist (DoH-Proxy)",
    "isc-kea-dhcp4-server": "Kea DHCPv4",
    "isc-kea-dhcp6-server": "Kea DHCPv6",
    "isc-kea-dhcp-ddns-server": "Kea DDNS",
    "caddy": "Caddy (HTTPS)",
    "ipam": "IPAM-Backend",
}

DEFAULT_SETTINGS = {
    "dns_listen_v4": ["127.0.0.1"],   # beim ersten Start um die Adresse des Hauptinterfaces ergaenzt
    "dns_listen_v6": ["::1"],
    "dns_allowed_extra": [],          # zusaetzliche Client-Netze (z.B. eigenes GUA-Prefix)
    "dns_resolution": "iterative",    # iterative | forward
    "dns_forwarders": [],             # Forwarder-IDs
    "dns_forward_policy": "only",     # only | first
    "dnssec_validation": True,
    "query_logging": True,
    "querylog_retention_days": 7,
    "dns_ns_name": "",                # leer = automatisch (ns.<erste Zone>)
    "rpz_enabled": True,
    "dhcp4_enabled": True,
    "dhcp6_enabled": True,
    "dhcp_interfaces4": [],           # beim ersten Start: Hauptinterface
    "dhcp_interfaces6": [],
    "dhcp_default_lease": 86400,
    "dhcp_default_dns4": [],          # leer = DNS-Listen-Adressen
    "dhcp_default_dns6": [],
    "discovery_interval_min": 60,
    "backup_keep": 14,
    "backup_hour": 3,
    "web_http_port": 80,              # Caddy (Weboberflaeche)
    "web_https_port": 443,
    "web_local_only": False,          # True: Caddy nur auf 127.0.0.1/::1 (hinter Reverse-Proxy)
    "guard_extra_ports": [],          # weitere Ports, die nur aus internen Netzen erreichbar sind
}
