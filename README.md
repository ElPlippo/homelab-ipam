# Homelab IPAM – IPAM, DNS (BIND), DHCP (Kea) und PKI

Webbasiertes DDI-System für das Homelab nach dem Vorbild von Infoblox und BlueCat. Das IPAM ist die einzige
Quelle der Wahrheit: Aus Netzen, Hosts, Zonen und Records erzeugt es die Konfiguration von BIND, Kea,
dnsdist und Caddy, prüft sie und rollt sie automatisch aus. Die Oberfläche ist deutschsprachig.

**Funktionen**

* **IPAM:** Blöcke und Netze (IPv4/IPv6, beliebig verschachtelt), VLANs, Adressbelegung, Discovery, CSV-Import/-Export
* **Hosts** wie bei Infoblox: Name + Adressen → A/AAAA, PTR, CNAMEs für Aliase und DHCP-Reservierung
* **DNS (BIND 9.20):** interne Zonen, Rekursion oder Forwarder (DNS, DoT, DoH), DNSSEC-Validierung,
  Blocklisten (RPZ), Statistik
* **DHCP (Kea 3.2):** DHCPv4/v6, Bereiche, Reservierungen, Relays, DDNS, Lease-Übersicht
* **PKI:** eigene Root-CA, Zertifikate ausstellen/erneuern/widerrufen, CRL, ACME-Server (certbot, Traefik …)
* **Let's Encrypt:** öffentliche Zertifikate inklusive Wildcards per DNS-Challenge, automatische Verlängerung
  (DNS-Anbieter derzeit: Domain Offensive / do.de)
* **System:** Benutzer mit Rollen und 2FA (TOTP), API-Tokens, REST-API (`/api/docs`), tägliche Backups

## Voraussetzungen

* Ein dedizierter Rechner oder eine VM mit **Debian 13 (trixie)**, amd64 oder arm64, mindestens 1 GB RAM
* Eine **feste IPv4-Adresse** (statisch konfiguriert oder per DHCP-Reservierung im Router)
* Ports **53** (DNS), **80/443** (Weboberfläche, änderbar) und **67/547** (DHCP) dürfen nicht belegt sein
* Internetzugang während der Installation (Paketquellen von ISC, PowerDNS, Caddy, PyPI, npm)

Es gibt zwei Installationswege: **nativ mit `install.sh`** (empfohlen, inklusive Firewall) oder **Docker**.

## Installation A: nativ (Debian 13 mit systemd)

```sh
git clone https://github.com/<konto>/homelab-ipam.git
cd homelab-ipam
sudo ./install.sh
```

Das Skript

1. bindet die Paketquellen der Hersteller ein (ISC BIND, ISC Kea 3.2, PowerDNS dnsdist 2.1, Caddy),
2. installiert die Pakete, legt den Systembenutzer `ipam` an und kopiert das Projekt nach `/opt/ipam`,
3. erzeugt **pro Installation neue Schlüssel** (rndc, TSIG für IPAM und DDNS) und die Startkonfiguration,
4. richtet die Firewall ein (`ipam-firewall.service`: DNS und Weboberfläche nur aus privaten Netzen),
5. startet alle Dienste und gibt URL sowie Zugangsdaten des ersten Administrators aus.

Optionen: `--http-port N --https-port N` (wenn 80/443 schon belegt sind), `--no-firewall`, `--yes`.

Die Netzwerkkonfiguration des Hosts (IP-Adressen, `/etc/resolv.conf`) wird **nicht** verändert.

## Installation B: Docker

```sh
git clone https://github.com/<konto>/homelab-ipam.git
cd homelab-ipam
docker compose up -d --build
docker compose logs ipam | grep -A3 Administrator     # Zugangsdaten des ersten Administrators
```

* Der Container nutzt das **Host-Netz** (`network_mode: host`): DHCP braucht Broadcasts und die echten
  Interfaces, DNS lauscht auf Port 53 des Hosts.
* Alle Daten (Datenbank, Schlüssel, Zonen, Leases, Zertifikate) liegen im Volume `ipam-data`.
  Schlüssel werden beim ersten Start erzeugt und sind **nicht** im Image enthalten.
* Die **Firewall verwaltet der Container nicht**. Sorge auf dem Host dafür, dass Port 53 und die
  Weboberfläche nicht aus dem Internet erreichbar sind.
* Ports der Weboberfläche beim ersten Start: `IPAM_HTTP_PORT` / `IPAM_HTTPS_PORT` in `docker-compose.yml`.
* Update: `git pull && docker compose up -d --build`

## Erste Schritte

1. **Weboberfläche** `https://<server-ip>/` öffnen. Der Browser warnt zunächst, weil das Zertifikat von der
   lokalen CA stammt. Das CA-Zertifikat gibt es unter `http://<server-ip>/api/ca.crt` (auch auf der
   Login-Seite) zum Import als vertrauenswürdige Stammzertifizierungsstelle.
2. Mit den ausgegebenen Zugangsdaten anmelden und unter *Mein Konto* das **Passwort ändern**
   (am besten auch 2FA aktivieren).
3. *Server-Einstellungen* prüfen: Listen-Adressen und DHCP-Interfaces wurden beim ersten Start aus der
   Standardroute ermittelt.
4. *Auflösung & Forwarder*: Standard ist iterative Auflösung über die Root-Server. Blockiert dein Netz
   ausgehende DNS-Anfragen (manche Router/Provider tun das), stattdessen Forwarder verwenden, z. B. DoH.
5. Eine **Zone** anlegen (z. B. `home.arpa` oder eine eigene Domain) und im *Adressraum* das Heimnetz
   mit Gateway und Zone eintragen.
6. Geräte als **Hosts** anlegen (einzeln oder per CSV-Import unter *Backup & Export*).
7. Clients diesen Server als DNS geben (im Router als lokalen DNS-Server eintragen).
8. Optional DHCP übernehmen: im Netz „DHCP" aktivieren, Bereich anlegen, dann den DHCP-Server des Routers
   **ausschalten**. Zwei DHCP-Server im selben Netz führen zu Problemen.
9. Optional unter *PKI › Zertifizierungsstelle* eine eigene Root-CA anlegen: Weboberfläche, eigene
   Zertifikate und ACME laufen dann über diese CA.
10. Optional dort auch *Let's Encrypt* einrichten (API-Token des DNS-Anbieters). Zuerst in der Umgebung „Test“
    bestellen, danach auf „Produktiv“ umstellen.

**Hinter einem Reverse-Proxy** (z. B. Nginx Proxy Manager auf 80/443): unter *Server-Einstellungen ›
Weboberfläche & Firewall* andere Ports wählen und „Nur lokal erreichbar" aktivieren; Proxy-Ports können
dort ebenfalls auf interne Netze beschränkt werden.

## Updates

```sh
cd /pfad/zu/homelab-ipam && git pull
sudo ./install.sh --yes          # nativ: idempotent, Schlüssel und Daten bleiben erhalten
docker compose up -d --build     # Docker
```

BIND, Kea, dnsdist und Caddy kommen aus den Herstellerquellen und werden mit `apt full-upgrade`
aktualisiert (nativ) bzw. beim Neubau des Images (Docker). Kea veröffentlicht jede Stable-Reihe in einem
eigenen Repository (3.2, 3.4 …): für einen Reihenwechsel in `deploy/setup/common.sh` `KEA_SERIES` anpassen.

## Funktionsweise

* **DNS-Records** werden per dynamischem Update (TSIG `ipam-key`) in BIND geschrieben. Von Kea per DDNS
  angelegte Einträge (mit DHCID-Record) bleiben unberührt und erscheinen in der Zonenansicht als „DDNS".
* **Kea** bekommt die komplette Konfiguration per Steuer-Socket (`config-test`, `config-set`,
  `config-write`). Leases bleiben erhalten.
* **DoH-Forwarder** laufen über dnsdist (je Forwarder ein lokaler Port `127.0.0.1:53xx`); **DoT** spricht BIND selbst.
* **DHCP in VLANs:** Router bzw. L3-Switch leitet DHCP per Relay an diesen Server weiter (`ip helper-address`
  bzw. DHCPv6-Relay). Kea wählt das Netz anhand der Relay-Adresse; das Netz muss im IPAM „DHCP" aktiviert haben.
* **Root-Zugriff** hat der Dienst nur über `/usr/local/sbin/ipam-helper` (fest definierte Aktionen per sudo).
* Generierte Dateien (`/etc/bind/ipam/`, `/etc/kea/*.conf`, `/etc/dnsdist/ipam/`, `/etc/caddy/Caddyfile`)
  nicht von Hand ändern, das IPAM überschreibt sie.

## Zertifikate an andere Dienste übergeben

Bei produktiven Let's-Encrypt-Zertifikaten gibt es den Schalter „An andere Dienste übergeben". Das IPAM legt dann
`fullchain.pem` und `privkey.pem` unter `/srv/certs/<erster Name>/` ab (lesbar für root und die Gruppe `certs`) und
aktualisiert sie bei jeder Verlängerung. Empfänger, z. B. Nginx Proxy Manager, werden in einer Datei eingetragen,
die root gehören muss (sie enthält Befehle, die als root laufen):

```sh
sudo groupadd --system certs
sudo install -d -m 755 /etc/ipam-certs
sudo install -m 644 deploy/cert-targets.example.json /etc/ipam-certs/targets.json   # anpassen
```

Je Empfänger: `cert` (Ordnername unter `/srv/certs`), optional `copy_to` (Zielordner), `docker` (Container, in dem
`test` und `reload` laufen; ohne Angabe laufen sie auf dem Host), `test` und `reload` als Argumentlisten. Schlägt
etwas fehl, werden die alten Dateien wiederhergestellt; alte Stände liegen in `/var/backups/ipam-certs`.
In der Docker-Variante des IPAM ist nur die Ablage möglich (`/srv/certs` als Volume einbinden).

## Verzeichnisse

| Pfad | Inhalt |
|---|---|
| `/opt/ipam` | Anwendung (Backend, Frontend, `deploy/` mit Systemvorlagen) |
| `/var/lib/ipam/ipam.db` | Datenbank (SQLite); Backups täglich in `/var/lib/ipam/backups` |
| `/etc/bind/ipam/` | generierte BIND-Konfiguration und TSIG-Schlüssel (`keys.conf`) |
| `/var/lib/bind/ipam/` | Zonendateien (dynamisch gepflegt) |
| `/etc/kea/` | generierte Kea-Konfiguration, DDNS-Schlüssel |
| `/etc/caddy/` | generiertes Caddyfile, eigenes Zertifikat (`tls/`), IPAM-CA (`ca/`) |
| `/srv/certs/`, `/etc/ipam-certs/` | übergebene Zertifikate und Liste der Empfänger |

Im Docker-Container liegen diese Pfade im Volume (`/data/...`).

## Häufige Aufgaben

Nativ (im Container jeweils `docker exec -it homelab-ipam` voranstellen):

```sh
# Passwort zurücksetzen (deaktiviert auch 2FA des Benutzers)
sudo -u ipam env PYTHONPATH=/opt/ipam/backend /opt/ipam/venv/bin/python -m ipam.cli reset-password admin

# Alles neu ausrollen
sudo -u ipam env PYTHONPATH=/opt/ipam/backend /opt/ipam/venv/bin/python -m ipam.cli deploy
```

**IP-Adresse des Servers ändern:** zuerst im Betriebssystem ändern, dann im IPAM unter
*Server-Einstellungen* die Listen-Adressen anpassen und den Host-Eintrag des Servers aktualisieren.

## Protokolle

* In der Oberfläche unter *System › Dienste* (alle Dienste)
* Nativ: `journalctl -u ipam`, `journalctl -u isc-kea-dhcp4-server`, BIND unter `/var/log/named/`
* Docker: `docker compose logs`, im Container unter `/var/log/ipam-services/` und `/var/log/named/`

## Sicherheit

* Das IPAM ist für das **interne Netz** gedacht. Weboberfläche und DNS nie direkt ins Internet freigeben.
* Backups enthalten die Datenbank inklusive TSIG-Schlüssel und (falls eingerichtet) des Root-CA-Schlüssels:
  vertraulich behandeln.

## Lizenz

[PolyForm Noncommercial 1.0.0](LICENSE): Nutzung, Änderung und Weitergabe sind für **nicht-kommerzielle
Zwecke** erlaubt, also privat, im eigenen Homelab, zum Lernen und Experimentieren sowie durch gemeinnützige
Organisationen, Bildungs- und öffentliche Einrichtungen. **Kommerzielle Nutzung ist nicht gestattet.**
Bei einer Weitergabe müssen der Lizenztext und die Zeile `Required Notice:` aus der Datei `LICENSE`
mitgegeben werden.

Die eingebundenen Dienste (BIND, Kea, dnsdist, Caddy) und Bibliotheken stehen unter ihren eigenen Lizenzen
und werden erst bei der Installation aus den jeweiligen Quellen bezogen.
