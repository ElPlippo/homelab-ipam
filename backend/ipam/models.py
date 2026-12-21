from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def now():
    return datetime.now(timezone.utc)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[object] = mapped_column(JSON)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16), default="reader")  # admin | editor | reader
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class WebSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)  # sha256 des Tokens
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    client: Mapped[str] = mapped_column(String(64), default="")


class ApiToken(Base):
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(String(128), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_used: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    user: Mapped[User] = relationship()


class Vlan(Base):
    __tablename__ = "vlans"
    id: Mapped[int] = mapped_column(primary_key=True)
    vid: Mapped[int] = mapped_column(Integer, unique=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="aktiv")  # aktiv | reserviert | veraltet


class Block(Base):
    __tablename__ = "blocks"
    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[Optional[int]] = mapped_column(ForeignKey("blocks.id", ondelete="RESTRICT"), nullable=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")


class Zone(Base):
    __tablename__ = "zones"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)   # ohne abschliessenden Punkt
    type: Mapped[str] = mapped_column(String(16), default="primary")  # primary | forward
    description: Mapped[str] = mapped_column(Text, default="")
    ttl: Mapped[int] = mapped_column(Integer, default=3600)
    refresh: Mapped[int] = mapped_column(Integer, default=3600)
    retry: Mapped[int] = mapped_column(Integer, default=900)
    expire: Mapped[int] = mapped_column(Integer, default=1209600)
    minimum: Mapped[int] = mapped_column(Integer, default=300)
    allow_ddns: Mapped[bool] = mapped_column(Boolean, default=True)
    forwarder_ids: Mapped[list] = mapped_column(JSON, default=list)
    forward_policy: Mapped[str] = mapped_column(String(8), default="only")
    dnssec_validate: Mapped[bool] = mapped_column(Boolean, default=False)  # nur Forward-Zonen


class Network(Base):
    __tablename__ = "networks"
    id: Mapped[int] = mapped_column(primary_key=True)
    block_id: Mapped[Optional[int]] = mapped_column(ForeignKey("blocks.id", ondelete="SET NULL"), nullable=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    location: Mapped[str] = mapped_column(String(128), default="")
    vlan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True)
    gateway: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    zone_id: Mapped[Optional[int]] = mapped_column(ForeignKey("zones.id", ondelete="SET NULL"), nullable=True)
    dhcp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    ddns_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    dhcp_interface: Mapped[str] = mapped_column(String(32), default="")
    lease_time: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dns_servers: Mapped[list] = mapped_column(JSON, default=list)
    ntp_servers: Mapped[list] = mapped_column(JSON, default=list)
    domain_search: Mapped[list] = mapped_column(JSON, default=list)
    options: Mapped[list] = mapped_column(JSON, default=list)   # [{"name": "...", "data": "..."}]
    discovery_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_discovery: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    vlan: Mapped[Optional[Vlan]] = relationship()
    zone: Mapped[Optional[Zone]] = relationship()
    ranges: Mapped[list["DhcpRange"]] = relationship(cascade="all, delete-orphan", order_by="DhcpRange.id")


class DhcpRange(Base):
    __tablename__ = "dhcp_ranges"
    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"))
    start: Mapped[str] = mapped_column(String(64))
    end: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text, default="")


class Reservation(Base):
    """Adresse reservieren ohne Host (z.B. Gateway, statisch vergeben, Drucker ohne DNS)."""
    __tablename__ = "reservations"
    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"))
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")


class Host(Base):
    """Host-Eintrag nach Infoblox-Vorbild: Name + Adressen -> DNS (A/AAAA/PTR/CNAME) + DHCP-Reservierung."""
    __tablename__ = "hosts"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255))       # Label relativ zur Zone, '@' fuer Apex
    zone_id: Mapped[Optional[int]] = mapped_column(ForeignKey("zones.id", ondelete="RESTRICT"), nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    ttl: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dns_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    create_ptr: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    zone: Mapped[Optional[Zone]] = relationship()
    addresses: Mapped[list["HostAddress"]] = relationship(cascade="all, delete-orphan", order_by="HostAddress.id",
                                                          back_populates="host")
    __table_args__ = (UniqueConstraint("name", "zone_id"),)


class HostAddress(Base):
    __tablename__ = "host_addresses"
    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="RESTRICT"))
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    mac: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    duid: Mapped[Optional[str]] = mapped_column(String(160), nullable=True)
    dhcp: Mapped[bool] = mapped_column(Boolean, default=False)
    host: Mapped[Host] = relationship(back_populates="addresses")
    network: Mapped[Network] = relationship()


class Record(Base):
    __tablename__ = "records"
    id: Mapped[int] = mapped_column(primary_key=True)
    zone_id: Mapped[int] = mapped_column(ForeignKey("zones.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))   # relativ, '@' = Apex
    type: Mapped[str] = mapped_column(String(16))
    ttl: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    value: Mapped[str] = mapped_column(Text)
    comment: Mapped[str] = mapped_column(Text, default="")


class PublishedRR(Base):
    """Welche RRsets das IPAM in BIND veroeffentlicht hat (fuer sauberes Entfernen)."""
    __tablename__ = "published_rr"
    id: Mapped[int] = mapped_column(primary_key=True)
    zone_name: Mapped[str] = mapped_column(String(255), index=True)
    name: Mapped[str] = mapped_column(String(255))   # absolut, mit Punkt
    type: Mapped[str] = mapped_column(String(16))
    __table_args__ = (UniqueConstraint("zone_name", "name", "type"),)


class Forwarder(Base):
    __tablename__ = "forwarders"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    protocol: Mapped[str] = mapped_column(String(8), default="dns")  # dns | dot | doh
    servers: Mapped[list] = mapped_column(JSON, default=list)        # IP-Adressen
    port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    tls_name: Mapped[str] = mapped_column(String(255), default="")   # Zertifikatsname / SNI
    doh_path: Mapped[str] = mapped_column(String(255), default="/dns-query")
    description: Mapped[str] = mapped_column(Text, default="")


class RpzList(Base):
    __tablename__ = "rpz_lists"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    url: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    refresh_hours: Mapped[int] = mapped_column(Integer, default=24)
    last_update: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str] = mapped_column(Text, default="")
    entry_count: Mapped[int] = mapped_column(Integer, default=0)


class RpzRule(Base):
    __tablename__ = "rpz_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(255), unique=True)
    action: Mapped[str] = mapped_column(String(16), default="block")  # block | allow | redirect
    target: Mapped[str] = mapped_column(String(255), default="")
    wildcard: Mapped[bool] = mapped_column(Boolean, default=True)
    comment: Mapped[str] = mapped_column(Text, default="")


class Discovered(Base):
    __tablename__ = "discovered"
    id: Mapped[int] = mapped_column(primary_key=True)
    network_id: Mapped[int] = mapped_column(ForeignKey("networks.id", ondelete="CASCADE"), index=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    mac: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class QueryLog(Base):
    __tablename__ = "query_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(Float)
    client: Mapped[str] = mapped_column(String(64))
    qname: Mapped[str] = mapped_column(String(255))
    qtype: Mapped[str] = mapped_column(String(16))
    __table_args__ = (Index("ix_query_ts", "ts"),)


class RpzHit(Base):
    __tablename__ = "rpz_hits"
    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[float] = mapped_column(Float)
    client: Mapped[str] = mapped_column(String(64))
    qname: Mapped[str] = mapped_column(String(255))
    policy: Mapped[str] = mapped_column(String(32), default="")
    __table_args__ = (Index("ix_rpz_ts", "ts"),)


class PkiCa(Base):
    """Root-CA des IPAM (es gibt hoechstens eine)."""
    __tablename__ = "pki_ca"
    id: Mapped[int] = mapped_column(primary_key=True)
    caddy_id: Mapped[str] = mapped_column(String(16))           # ID der CA in Caddy (ipam + 8 hex)
    name: Mapped[str] = mapped_column(String(128))
    organization: Mapped[str] = mapped_column(String(128), default="")
    key_type: Mapped[str] = mapped_column(String(16))
    cert_pem: Mapped[str] = mapped_column(Text)
    key_pem: Mapped[str] = mapped_column(Text)
    base_url: Mapped[str] = mapped_column(String(255))           # http://<name> fuer CRL/AIA
    default_days: Mapped[int] = mapped_column(Integer, default=365)
    acme_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    acme_days: Mapped[int] = mapped_column(Integer, default=30)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Certificate(Base):
    __tablename__ = "certificates"
    id: Mapped[int] = mapped_column(primary_key=True)
    serial: Mapped[str] = mapped_column(String(64), unique=True)
    common_name: Mapped[str] = mapped_column(String(255))
    dns_names: Mapped[list] = mapped_column(JSON, default=list)
    ip_addresses: Mapped[list] = mapped_column(JSON, default=list)
    profile: Mapped[str] = mapped_column(String(16), default="server")   # server | client | both
    source: Mapped[str] = mapped_column(String(16), default="key")       # key (Schluessel im IPAM) | csr
    key_type: Mapped[str] = mapped_column(String(16), default="")
    cert_pem: Mapped[str] = mapped_column(Text)
    key_pem: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoke_reason: Mapped[str] = mapped_column(String(32), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    host_id: Mapped[Optional[int]] = mapped_column(ForeignKey("hosts.id", ondelete="SET NULL"), nullable=True)
    renewed_from: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    host: Mapped[Optional[Host]] = relationship()


class LeCertificate(Base):
    """Zertifikat von Let's Encrypt. Bei der Verlaengerung wird dieselbe Zeile aktualisiert."""
    __tablename__ = "le_certificates"
    id: Mapped[int] = mapped_column(primary_key=True)
    names: Mapped[list] = mapped_column(JSON)
    env: Mapped[str] = mapped_column(String(16))                        # production | staging
    key_type: Mapped[str] = mapped_column(String(16), default="ec256")
    description: Mapped[str] = mapped_column(Text, default="")
    auto_renew: Mapped[bool] = mapped_column(Boolean, default=True)
    use_web: Mapped[bool] = mapped_column(Boolean, default=False)       # wird von der Weboberflaeche verwendet
    export: Mapped[bool] = mapped_column(Boolean, default=False)        # Ablage unter /srv/certs + Empfaenger
    export_result: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    running: Mapped[bool] = mapped_column(Boolean, default=False)
    step: Mapped[str] = mapped_column(String(255), default="")
    last_error: Mapped[str] = mapped_column(Text, default="")
    fail_count: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    chain_pem: Mapped[Optional[str]] = mapped_column(Text, nullable=True)   # Serverzertifikat + Zwischenzertifikate
    key_pem: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    not_before: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoke_reason: Mapped[str] = mapped_column(String(32), default="")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
