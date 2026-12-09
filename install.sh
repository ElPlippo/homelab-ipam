#!/bin/bash
# Homelab IPAM - Installation auf Debian 13 (trixie) mit systemd.
#
#   sudo ./install.sh [--http-port N] [--https-port N] [--no-firewall] [--yes]
#
# Installiert BIND 9.20 (ISC), Kea 3.2 (ISC), dnsdist 2.1 (PowerDNS) und Caddy aus den Paketquellen
# der Hersteller, richtet das IPAM unter /opt/ipam ein und startet alle Dienste.
# Die Netzwerkkonfiguration des Hosts (IP-Adressen, Resolver) wird NICHT veraendert.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
HTTP_PORT=80 HTTPS_PORT=443 FIREWALL=1 ASSUME_YES=0
while [ $# -gt 0 ]; do
    case "$1" in
        --http-port) HTTP_PORT="$2"; shift 2 ;;
        --https-port) HTTPS_PORT="$2"; shift 2 ;;
        --no-firewall) FIREWALL=0; shift ;;
        --yes|-y) ASSUME_YES=1; shift ;;
        -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
        *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
    esac
done

. "$SRC/deploy/setup/common.sh"

# ------------------------------------------------------------------ Vorabpruefungen
[ "$(id -u)" = 0 ] || die "Bitte als root ausfuehren (sudo ./install.sh)"
. /etc/os-release
[ "${VERSION_CODENAME:-}" = trixie ] || die "Nur fuer Debian 13 (trixie) getestet, gefunden: ${PRETTY_NAME:-unbekannt}"
case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) die "Nicht unterstuetzte Architektur: $(dpkg --print-architecture)";; esac
[ -d /run/systemd/system ] || die "systemd laeuft nicht. Fuer Container bitte die Docker-Variante verwenden (siehe README)."

port_owner() { ss -Hlnp "( sport = :$1 )" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2 || true; }
for p in 53 "$HTTP_PORT" "$HTTPS_PORT"; do
    o=$(port_owner "$p")
    case "$o" in ""|named|caddy) ;; *)
        die "Port $p ist bereits belegt (Prozess: $o). Anderen Port waehlen (--http-port/--https-port) bzw. den Dienst beenden." ;;
    esac
done
if systemctl is-active -q systemd-resolved 2>/dev/null && ss -Hlnu 'sport = :53' | grep -q 127.0.0.53 || false; then
    log "Hinweis: systemd-resolved lauscht auf 127.0.0.53:53 - das stoert BIND nicht (BIND nutzt 127.0.0.1 und die Host-Adressen)."
fi

DEV=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' || true)
ADDR=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' || true)
cat <<EOF

  Homelab IPAM wird installiert nach /opt/ipam
  Erkanntes Interface: ${DEV:-?}  Adresse: ${ADDR:-?}
  Weboberflaeche:      http ${HTTP_PORT}, https ${HTTPS_PORT}
  Firewall (nftables): $( [ $FIREWALL = 1 ] && echo "DNS/Web nur aus internen Netzen" || echo "nicht eingerichtet" )

  Die Adresse sollte statisch sein (DHCP-Reservierung oder feste IP), da Clients diesen Server als DNS nutzen.
EOF
if [ $ASSUME_YES = 0 ]; then read -r -p "  Fortfahren? [j/N] " a; case "$a" in j|J|y|Y) ;; *) exit 1;; esac; fi

# ------------------------------------------------------------------ Installation
export DEBIAN_FRONTEND=noninteractive
add_repos
install_packages nftables nodejs npm rsync

if [ "$SRC" != "$IPAM_DIR" ]; then
    log "Dateien nach $IPAM_DIR kopieren"
    install -d -m 755 "$IPAM_DIR"
    rsync -a --delete --exclude venv --exclude node_modules --exclude frontend/dist "$SRC/" "$IPAM_DIR/"
fi
chown -R root:root "$IPAM_DIR"; chmod -R go-w "$IPAM_DIR"

setup_users
install_app build
export IPAM_HTTP_PORT="$HTTP_PORT" IPAM_HTTPS_PORT="$HTTPS_PORT"
init_state

log "systemd-Dienste"
install -m 644 "$IPAM_DIR/deploy/ipam.service" /etc/systemd/system/ipam.service
for s in isc-kea-dhcp4-server isc-kea-dhcp6-server isc-kea-dhcp-ddns-server; do
    install -d "/etc/systemd/system/$s.service.d"
    install -m 644 "$IPAM_DIR/deploy/kea-dropin.conf" "/etc/systemd/system/$s.service.d/ipam.conf"
done
if [ $FIREWALL = 1 ]; then
    install -d -m 755 /etc/nftables.d
    install -m 644 "$IPAM_DIR/deploy/10-ipam-guard.nft" /etc/nftables.d/10-ipam-guard.nft
    install -m 644 "$IPAM_DIR/deploy/ipam-firewall.service" /etc/systemd/system/ipam-firewall.service
fi
systemctl daemon-reload
[ $FIREWALL = 1 ] && systemctl enable --now ipam-firewall.service
for s in named dnsdist isc-kea-dhcp4-server isc-kea-dhcp6-server isc-kea-dhcp-ddns-server caddy; do
    systemctl enable -q "$s"; systemctl restart "$s"
done
systemctl enable -q ipam; systemctl restart ipam

log "Warte auf das IPAM"
code=""
for i in $(seq 1 60); do
    code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/api/auth/me || true)
    [ "$code" = 401 ] && break
    sleep 1
done
[ "$code" = 401 ] || die "Das IPAM antwortet nicht. Log: journalctl -u ipam -n 50"
copy_local_ca
CRED=$(ensure_admin || true)

URL="https://${ADDR:-<server-ip>}$( [ "$HTTPS_PORT" = 443 ] || echo ":$HTTPS_PORT" )/"
cat <<EOF

  Installation abgeschlossen.

  Weboberflaeche:  $URL
  CA-Zertifikat:   http://${ADDR:-<server-ip>}$( [ "$HTTP_PORT" = 80 ] || echo ":$HTTP_PORT" )/api/ca.crt  (im Browser/OS importieren)
EOF
if [ -n "$CRED" ]; then
    printf '\n  Erster Administrator (bitte nach der Anmeldung aendern):\n%s\n' "$(echo "$CRED" | sed 's/^/    /')"
fi
cat <<'EOF'

  Naechste Schritte: siehe README.md, Abschnitt "Erste Schritte".
EOF
