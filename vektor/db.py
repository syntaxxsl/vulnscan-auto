# -*- coding: utf-8 -*-
"""Veritabanı modelleri ve oturum yönetimi (SQLAlchemy 2, SQLite/PostgreSQL)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


def yeni_id() -> str:
    return str(uuid.uuid4())


def simdi() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Zamanli:
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi, nullable=False)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    plan: Mapped[str] = mapped_column(String(40), default="self")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(40), default="test_expert")
    totp_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    backup_codes: Mapped[list | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    owner_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)


class Target(Base):
    __tablename__ = "targets"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(20), default="url")  # domain/ip/url/cidr
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    scope_status: Mapped[str] = mapped_column(String(20), default="in_scope")
    priority: Mapped[int] = mapped_column(Integer, default=3)
    tags: Mapped[list | None] = mapped_column(JSON, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")
    version_no: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ScopeList(Base):
    __tablename__ = "scope_lists"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    list_type: Mapped[str] = mapped_column(String(10), default="allow")  # allow/deny
    target_type: Mapped[str] = mapped_column(String(20), default="domain")  # domain/ip/cidr/url
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    note: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class ScanProfile(Base):
    __tablename__ = "scan_profiles"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    modules: Mapped[list | None] = mapped_column(JSON, nullable=True)  # boş = tümü
    mode: Mapped[str] = mapped_column(String(20), default="standard")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)


class ScheduledScan(Base):
    __tablename__ = "scheduled_scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(160), default="")
    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    profile_id: Mapped[str | None] = mapped_column(ForeignKey("scan_profiles.id", ondelete="SET NULL"), nullable=True)
    mode: Mapped[str] = mapped_column(String(20), default="standard")
    interval_minutes: Mapped[int] = mapped_column(Integer, default=1440)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    profile_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    hedef: Mapped[str] = mapped_column(String(500), default="")
    mode: Mapped[str] = mapped_column(String(20), default="standard")
    modules: Mapped[list | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    error: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, index=True)


class ScanTimeline(Base):
    __tablename__ = "scan_timeline"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    module: Mapped[str] = mapped_column(String(80), nullable=False)
    step: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(20), default="tamam")
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    hedef: Mapped[str] = mapped_column(String(500), default="")
    module: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    evidence_text: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="bilgi", index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    cwe: Mapped[str] = mapped_column(String(40), default="")
    owasp: Mapped[str] = mapped_column(String(120), default="")
    mitre: Mapped[str] = mapped_column(String(120), default="")
    fingerprint_hash: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(30), default="yeni", index=True)
    tags: Mapped[list | None] = mapped_column(JSON, default=list)
    sla_deadline: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    version_no: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(30), default="request_response")
    data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    hash: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    legal_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    manual_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class Comment(Base):
    __tablename__ = "comments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class Retest(Base):
    __tablename__ = "retests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending/running/completed
    result: Mapped[str | None] = mapped_column(String(20), nullable=True)  # confirmed/not_found
    diff: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    scheduled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(10), default="html")
    file_path: Mapped[str] = mapped_column(String(500), default="")
    hash: Mapped[str] = mapped_column(String(64), default="")
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    version_no: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(60), default="")
    entity_id: Mapped[str] = mapped_column(String(60), default="")
    old_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    new_value: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[str] = mapped_column(String(60), default="")
    user_agent: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, index=True)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    key_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    permissions: Mapped[list | None] = mapped_column(JSON, default=list)
    rate_limit: Mapped[int] = mapped_column(Integer, default=1000)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Setting(Base):
    __tablename__ = "settings"
    __table_args__ = (UniqueConstraint("tenant_id", "key", name="uq_settings_tenant_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(100), nullable=False)
    value: Mapped[dict | list | str | int | float | None] = mapped_column(JSON, nullable=True)
    version_no: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=simdi, onupdate=simdi)


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    type: Mapped[str] = mapped_column(String(60), default="genel")
    message: Mapped[str] = mapped_column(Text, default="")
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    channel: Mapped[str] = mapped_column(String(30), default="panel")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class NotificationPref(Base):
    __tablename__ = "user_notification_prefs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    channel: Mapped[str] = mapped_column(String(30), default="panel")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class Webhook(Base):
    __tablename__ = "webhooks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    events: Mapped[list | None] = mapped_column(JSON, default=list)
    secret: Mapped[str] = mapped_column(String(120), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class Outbox(Base):
    __tablename__ = "outbox"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DeadLetter(Base):
    __tablename__ = "dead_letter_queue"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    webhook_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class ActiveSession(Base):
    __tablename__ = "active_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    device: Mapped[str] = mapped_column(String(120), default="")
    ip: Mapped[str] = mapped_column(String(60), default="")
    user_agent: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SlaPolicy(Base):
    __tablename__ = "sla_policies"
    __table_args__ = (UniqueConstraint("tenant_id", "severity", name="uq_sla_tenant_severity"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    resolution_hours: Mapped[int] = mapped_column(Integer, default=72)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class RetentionPolicy(Base):
    __tablename__ = "retention_policies"
    __table_args__ = (UniqueConstraint("tenant_id", "data_type", name="uq_retention_tenant_type"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    data_type: Mapped[str] = mapped_column(String(40), nullable=False)  # evidence/reports/scans
    retention_days: Mapped[int] = mapped_column(Integer, default=90)
    legal_hold_override: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


class FindingRelation(Base):
    __tablename__ = "finding_relations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=yeni_id)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    from_finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    to_finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    relation_type: Mapped[str] = mapped_column(String(40), default="related")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=simdi)


# ---------------------------------------------------------------- motor / oturum

def motor_olustur(url: str):
    kwargs = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
    engine = create_engine(url, pool_pre_ping=True, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _pragmalar(dbapi_bag, _kayit):
            imlec = dbapi_bag.cursor()
            imlec.execute("PRAGMA journal_mode=WAL")
            imlec.execute("PRAGMA foreign_keys=ON")
            imlec.execute("PRAGMA busy_timeout=15000")
            imlec.close()
    return engine


def oturum_fabrikasi(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def tablolari_kur(engine):
    Base.metadata.create_all(engine)
    # Eski veritabanlarına signature kolonunu ekle (RSA rapor imzası)
    from sqlalchemy import inspect
    try:
        kolonlar = {k["name"] for k in inspect(engine).get_columns("reports")}
        if "signature" not in kolonlar:
            with engine.begin() as bag:
                bag.execute(text("ALTER TABLE reports ADD COLUMN signature TEXT"))
    except Exception:
        pass
    if engine.dialect.name == "sqlite":
        with engine.begin() as bag:
            bag.execute(text(
                "CREATE TRIGGER IF NOT EXISTS audit_salt_okunur_guncelle BEFORE UPDATE ON audit_logs "
                "BEGIN SELECT RAISE(ABORT, 'audit_logs salt-okunur'); END"
            ))
            bag.execute(text(
                "CREATE TRIGGER IF NOT EXISTS audit_salt_okunur_sil BEFORE DELETE ON audit_logs "
                "BEGIN SELECT RAISE(ABORT, 'audit_logs salt-okunur'); END"
            ))
    else:
        with engine.begin() as bag:
            for ad, olay in (("audit_salt_okunur_guncelle", "UPDATE"), ("audit_salt_okunur_sil", "DELETE")):
                bag.execute(text(f"DROP RULE IF EXISTS {ad} ON audit_logs"))
                bag.execute(text(
                    f"CREATE RULE {ad} AS ON {olay} TO audit_logs DO INSTEAD NOTHING"
                ))
