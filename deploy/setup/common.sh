#!/bin/bash
# Gemeinsame Setup-Funktionen fuer install.sh (systemd) und das Docker-Image.
# Alle Funktionen sind idempotent: vorhandene Schluessel und Konfigurationen bleiben erhalten.

IPAM_DIR="${IPAM_DIR:-/opt/ipam}"
KEA_SERIES="${KEA_SERIES:-kea-3-2}"
DNSDIST_SERIES="${DNSDIST_SERIES:-dnsdist-21}"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mFehler:\033[0m %s\n' "$*" >&2; exit 1; }

# ------------------------------------------------------------------ Paketquellen der Hersteller
_fetch_key() {   # url ziel  (ASCII-armored oder binaer)
    local tmp; tmp=$(mktemp)
    curl -fsSL "$1" -o "$tmp" || die "Schluessel nicht ladbar: $1"
    if grep -q "BEGIN PGP" "$tmp"; then gpg --dearmor --yes -o "$2" "$tmp"; else install -m 644 "$tmp" "$2"; fi
    chmod 644 "$2"; rm -f "$tmp"
}

add_repos() {
    log "Paketquellen (ISC BIND, ISC Kea, PowerDNS dnsdist, Caddy)"
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl gnupg >/dev/null
    install -d -m 755 /etc/apt/keyrings
    local codename; codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
    _fetch_key https://packages.sury.org/bind/apt.gpg /etc/apt/keyrings/isc-bind.gpg
    _fetch_key "https://dl.cloudsmith.io/public/isc/${KEA_SERIES}/gpg.key" /etc/apt/keyrings/isc-kea.gpg
    _fetch_key https://repo.powerdns.com/FD380FBB-pub.asc /etc/apt/keyrings/powerdns.gpg
    _fetch_key https://dl.cloudsmith.io/public/caddy/stable/gpg.key /etc/apt/keyrings/caddy.gpg
    echo "deb [signed-by=/etc/apt/keyrings/isc-bind.gpg] https://packages.sury.org/bind/ ${codename} main" \
        > /etc/apt/sources.list.d/isc-bind.list
    echo "deb [signed-by=/etc/apt/keyrings/isc-kea.gpg] https://dl.cloudsmith.io/public/isc/${KEA_SERIES}/deb/debian ${codename} main" \
        > /etc/apt/sources.list.d/isc-kea.list
    echo "deb [signed-by=/etc/apt/keyrings/powerdns.gpg] https://repo.powerdns.com/debian ${codename}-${DNSDIST_SERIES} main" \
        > /etc/apt/sources.list.d/powerdns-dnsdist.list
    printf 'Package: dnsdist*\nPin: origin repo.powerdns.com\nPin-Priority: 600\n' > /etc/apt/preferences.d/dnsdist
    echo "deb [signed-by=/etc/apt/keyrings/caddy.gpg] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" \
        > /etc/apt/sources.list.d/caddy.list
    apt-get update -qq
}

install_packages() {   # weitere Pakete als Argumente
    log "Pakete installieren"
    apt-get install -y -qq --no-install-recommends \
        bind9 bind9-utils bind9-dnsutils \
        isc-kea-dhcp4-server isc-kea-dhcp6-server isc-kea-dhcp-ddns-server isc-kea-hooks \
        dnsdist caddy \
        python3 python3-venv sudo sqlite3 openssl iproute2 iputils-ping "$@" >/dev/null
}

# ------------------------------------------------------------------ Benutzer und Anwendung
setup_users() {
    log "Systembenutzer ipam"
    id ipam >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ipam --shell /usr/sbin/nologin ipam
    local g
    for g in bind _kea _dnsdist systemd-journal; do
        if getent group "$g" >/dev/null; then usermod -aG "$g" ipam; fi
    done
}

install_app() {   # $1 = "build" -> Frontend bauen (braucht nodejs/npm)
    log "IPAM-Anwendung (Python-venv${1:+, Frontend})"
    [ -d "$IPAM_DIR/venv" ] || python3 -m venv "$IPAM_DIR/venv"
    "$IPAM_DIR/venv/bin/pip" install -q --upgrade pip
    "$IPAM_DIR/venv/bin/pip" install -q -r "$IPAM_DIR/backend/requirements.txt"
    if [ "$1" = "build" ]; then
        (cd "$IPAM_DIR/frontend" && npm ci --no-audit --no-fund --loglevel=error && npx vite build --logLevel warn)
    fi
    [ -f "$IPAM_DIR/frontend/dist/index.html" ] || die "Frontend fehlt ($IPAM_DIR/frontend/dist)"
    install -m 755 "$IPAM_DIR/deploy/ipam-helper" /usr/local/sbin/ipam-helper
    install -m 440 "$IPAM_DIR/deploy/sudoers-ipam" /etc/sudoers.d/ipam
    visudo -cqf /etc/sudoers.d/ipam || die "sudoers-Datei ungueltig"
}

# ------------------------------------------------------------------ Laufzeitzustand (Schluessel, Startkonfiguration)
_backup_once() { [ -e "$1" ] && [ ! -e "$1.pre-ipam" ] && cp -a "$1" "$1.pre-ipam"; return 0; }

init_state() {
    log "Verzeichnisse, Schluessel und Startkonfiguration"
    install -d -o ipam -g ipam -m 750 /var/lib/ipam /var/lib/ipam/backups /var/lib/ipam/rpz
    install -d -o ipam -g bind -m 2750 /etc/bind/ipam
    install -d -o bind -g bind -m 2775 /var/lib/bind/ipam /var/log/named
    install -d -o bind -g bind -m 775 /var/cache/bind
    install -d -o _kea -g _kea -m 750 /etc/kea /var/lib/kea
    install -d -o ipam -g _dnsdist -m 2750 /etc/dnsdist/ipam

    # BIND: rndc- und TSIG-Schluessel (pro Installation erzeugt, nie im Repository/Image)
    if [ ! -s /etc/bind/rndc.key ]; then
        rndc-confgen -a -k rndc-key -c /etc/bind/rndc.key >/dev/null 2>&1
    fi
    chown bind:bind /etc/bind/rndc.key; chmod 640 /etc/bind/rndc.key
    if [ ! -s /etc/bind/ipam/keys.conf ]; then
        { tsig-keygen -a hmac-sha256 ipam-key; tsig-keygen -a hmac-sha256 kea-ddns; } > /etc/bind/ipam/keys.conf
    fi
    chown ipam:bind /etc/bind/ipam/keys.conf; chmod 640 /etc/bind/ipam/keys.conf
    if ! grep -q "/etc/bind/ipam/options.conf" /etc/bind/named.conf 2>/dev/null; then
        _backup_once /etc/bind/named.conf
        install -o root -g bind -m 644 "$IPAM_DIR/deploy/named.conf" /etc/bind/named.conf
    fi
    if [ ! -s /etc/bind/ipam/options.conf ]; then   # Platzhalter bis zum ersten Deploy durch das IPAM
        printf 'options {\n  directory "/var/cache/bind";\n  listen-on { 127.0.0.1; };\n  listen-on-v6 { ::1; };\n  recursion yes;\n  allow-recursion { 127.0.0.1; ::1; };\n};\n' \
            > /etc/bind/ipam/options.conf
    fi
    [ -e /etc/bind/ipam/zones.conf ] || : > /etc/bind/ipam/zones.conf
    chown ipam:bind /etc/bind/ipam/options.conf /etc/bind/ipam/zones.conf
    chmod 640 /etc/bind/ipam/options.conf /etc/bind/ipam/zones.conf

    # Kea: Startkonfiguration mit Steuer-Sockets (danach verwaltet das IPAM sie per config-set/config-write)
    if [ ! -s /etc/kea/kea-ddns.tsig ]; then
        sed -n '/key "kea-ddns"/,/};/s/.*secret "\(.*\)";.*/\1/p' /etc/bind/ipam/keys.conf | tr -d '\n' > /etc/kea/kea-ddns.tsig
    fi
    chown _kea:_kea /etc/kea/kea-ddns.tsig; chmod 400 /etc/kea/kea-ddns.tsig
    local v
    for v in 4 6; do
        if ! grep -q "kea${v}-ctrl-socket" "/etc/kea/kea-dhcp${v}.conf" 2>/dev/null; then
            _backup_once "/etc/kea/kea-dhcp${v}.conf"
            cat > "/etc/kea/kea-dhcp${v}.conf" <<EOF
{ "Dhcp${v}": {
    "interfaces-config": { "interfaces": [] },
    "control-sockets": [ { "socket-type": "unix", "socket-name": "kea${v}-ctrl-socket" } ],
    "lease-database": { "type": "memfile", "persist": true, "lfc-interval": 3600 },
    "hooks-libraries": [ { "library": "libdhcp_lease_cmds.so" }, { "library": "libdhcp_stat_cmds.so" } ],
    "loggers": [ { "name": "kea-dhcp${v}", "severity": "INFO", "output-options": [ { "output": "stdout" } ] } ]
} }
EOF
        fi
    done
    if ! grep -q "kea-ddns-ctrl-socket" /etc/kea/kea-dhcp-ddns.conf 2>/dev/null; then
        _backup_once /etc/kea/kea-dhcp-ddns.conf
        cat > /etc/kea/kea-dhcp-ddns.conf <<'EOF'
{ "DhcpDdns": {
    "ip-address": "127.0.0.1", "port": 53001,
    "control-sockets": [ { "socket-type": "unix", "socket-name": "kea-ddns-ctrl-socket" } ],
    "tsig-keys": [], "forward-ddns": {}, "reverse-ddns": {},
    "loggers": [ { "name": "kea-dhcp-ddns", "severity": "INFO", "output-options": [ { "output": "stdout" } ] } ]
} }
EOF
    fi
    chown _kea:_kea /etc/kea/kea-dhcp4.conf /etc/kea/kea-dhcp6.conf /etc/kea/kea-dhcp-ddns.conf
    chmod 640 /etc/kea/kea-dhcp4.conf /etc/kea/kea-dhcp6.conf /etc/kea/kea-dhcp-ddns.conf

    # dnsdist: nur lokaler DoH-Client fuer BIND
    if ! grep -q 'includeDirectory("/etc/dnsdist/ipam")' /etc/dnsdist/dnsdist.conf 2>/dev/null; then
        _backup_once /etc/dnsdist/dnsdist.conf
        install -m 644 "$IPAM_DIR/deploy/dnsdist.conf" /etc/dnsdist/dnsdist.conf
    fi
    if [ ! -s /etc/dnsdist/ipam/00-ipam.conf ]; then
        printf -- '-- generiert durch IPAM\nsetLocal("127.0.0.1:5300")\nsetServFailWhenNoServer(true)\n' > /etc/dnsdist/ipam/00-ipam.conf
    fi
    chown ipam:_dnsdist /etc/dnsdist/ipam/00-ipam.conf; chmod 640 /etc/dnsdist/ipam/00-ipam.conf

    # Caddy: Ports der Weboberflaeche (aus IPAM_HTTP_PORT/IPAM_HTTPS_PORT, nur beim ersten Mal) und Caddyfile
    if [ ! -s /etc/caddy/ipam-web.json ]; then
        printf '{"http_port": %d, "https_port": %d, "local_only": %s}\n' "${IPAM_HTTP_PORT:-80}" "${IPAM_HTTPS_PORT:-443}" \
            "$( [ "${IPAM_LOCAL_ONLY:-0}" = 1 ] && echo true || echo false )" > /etc/caddy/ipam-web.json
        chmod 644 /etc/caddy/ipam-web.json
    fi
    _backup_once /etc/caddy/Caddyfile
    /usr/local/sbin/ipam-helper caddy-write
}

# Root-Zertifikat der lokalen Caddy-CA fuer den Download auf der Login-Seite bereitstellen
copy_local_ca() {
    local src=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt i
    for i in $(seq 1 30); do
        if [ -s "$src" ]; then
            install -o ipam -g ipam -m 644 "$src" /var/lib/ipam/ca.crt
            return 0
        fi
        sleep 1
    done
    echo "Hinweis: Caddy-CA noch nicht vorhanden, CA-Download erst nach dem naechsten Start verfuegbar." >&2
}

# Erster Administrator (nur wenn noch keiner existiert). Gibt Benutzer und Passwort aus.
ensure_admin() {
    local n
    n=$(sudo -u ipam env PYTHONPATH="$IPAM_DIR/backend" "$IPAM_DIR/venv/bin/python" - <<'EOF'
from ipam.db import init_db, session_scope
from ipam.models import User
init_db()
with session_scope() as db:
    print(db.query(User).count())
EOF
)
    [ "$n" = "0" ] || return 0
    (cd /var/lib/ipam && sudo -u ipam env PYTHONPATH="$IPAM_DIR/backend" "$IPAM_DIR/venv/bin/python" \
        -m ipam.cli create-admin "${IPAM_ADMIN_USER:-admin}" ${IPAM_ADMIN_PASSWORD:+"$IPAM_ADMIN_PASSWORD"})
}
