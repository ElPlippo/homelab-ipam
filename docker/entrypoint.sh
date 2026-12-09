#!/bin/bash
# Start des IPAM-Containers: Volume vorbereiten, Schluessel/Startkonfiguration erzeugen, supervisord starten.
set -euo pipefail
. /usr/local/lib/ipam-setup.sh

# Persistente Verzeichnisse beim ersten Start aus der Vorlage anlegen
for d in /etc/bind /var/lib/bind /var/cache/bind /etc/kea /var/lib/kea /etc/dnsdist /etc/caddy /var/lib/caddy /var/lib/ipam; do
    if [ ! -e "/data$d" ]; then
        mkdir -p "/data$(dirname "$d")"
        cp -a "/usr/share/ipam-seed$d" "/data$d"
    fi
done

# Laufzeitverzeichnisse (sonst von systemd angelegt)
install -d -o _kea -g _kea -m 750 /run/kea
install -d -o bind -g bind -m 775 /run/named
install -d -m 755 /var/log/ipam-services
install -d -o bind -g bind -m 2775 /var/log/named

init_state

# Erster Administrator: Zugangsdaten erscheinen einmalig im Container-Log (docker compose logs)
(
    for i in $(seq 1 90); do
        code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/api/auth/me || true)
        [ "$code" = 401 ] && break
        sleep 1
    done
    copy_local_ca
    cred=$(ensure_admin || true)
    if [ -n "$cred" ]; then
        echo "=================================================================="
        echo " Erster Administrator (bitte nach der Anmeldung aendern):"
        echo "$cred" | sed 's/^/   /'
        echo "=================================================================="
    fi
) &

exec /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf
