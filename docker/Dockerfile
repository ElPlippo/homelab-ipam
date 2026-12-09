# Homelab IPAM - alle Dienste (BIND, Kea, dnsdist, Caddy, IPAM) in einem Container unter supervisord.
# Bauen und starten:  docker compose up -d --build   (siehe docker-compose.yml und README)

# ---------- Frontend bauen
FROM node:20-bookworm-slim AS web
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund --loglevel=error
COPY frontend/ ./
RUN npx vite build --logLevel warn

# ---------- Laufzeit-Image
FROM debian:trixie-slim
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive IPAM_RUNTIME=docker IPAM_DIR=/opt/ipam LANG=C.UTF-8
COPY deploy/setup/common.sh /usr/local/lib/ipam-setup.sh
RUN . /usr/local/lib/ipam-setup.sh \
 && add_repos \
 && install_packages supervisor libcap2-bin procps \
 && rm -rf /var/lib/apt/lists/*
# Dienste starten als eigene Benutzer, brauchen aber privilegierte Ports bzw. Raw-Sockets (DHCP)
RUN setcap cap_net_bind_service,cap_net_raw+ep /usr/sbin/kea-dhcp4 \
 && setcap cap_net_bind_service+ep /usr/sbin/kea-dhcp6 \
 && setcap cap_net_bind_service+ep /usr/bin/caddy

COPY . /opt/ipam
COPY --from=web /src/dist /opt/ipam/frontend/dist
RUN . /usr/local/lib/ipam-setup.sh && setup_users && install_app \
 && chown -R root:root /opt/ipam && chmod -R go-w /opt/ipam

# Persistente Pfade liegen im Volume /data. Die Paketinhalte werden als Vorlage abgelegt und beim ersten Start
# kopiert. Schluessel werden NICHT ins Image uebernommen, sondern pro Installation erzeugt.
RUN set -e; for d in /etc/bind /var/lib/bind /var/cache/bind /etc/kea /var/lib/kea /etc/dnsdist /etc/caddy /var/lib/caddy /var/lib/ipam; do \
      mkdir -p "$d" "/usr/share/ipam-seed$(dirname "$d")"; \
      mv "$d" "/usr/share/ipam-seed$d"; ln -s "/data$d" "$d"; \
    done; \
    rm -f /usr/share/ipam-seed/etc/bind/rndc.key /usr/share/ipam-seed/etc/kea/kea-ddns.tsig

COPY docker/supervisord.conf /etc/supervisor/supervisord.conf
COPY docker/entrypoint.sh /usr/local/sbin/ipam-entrypoint
RUN chmod 755 /usr/local/sbin/ipam-entrypoint

VOLUME /data
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s \
  CMD curl -fs -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/api/auth/me | grep -q 401 || exit 1
ENTRYPOINT ["/usr/local/sbin/ipam-entrypoint"]
