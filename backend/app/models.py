"""
SQLAlchemy ORM models.
"""
from __future__ import annotations
import enum
from datetime import datetime
from typing import Optional
from sqlalchemy import (
    String, Integer, Float, Boolean, DateTime, Text, Enum,
    ForeignKey, JSON
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


# ── Enums ────────────────────────────────────────────────────────────────────

class LoginProvider(str, enum.Enum):
    local    = "local"
    google   = "google"
    github   = "github"


class SeverityLevel(str, enum.Enum):
    low      = "low"
    medium   = "medium"
    high     = "high"
    critical = "critical"


class ThreatType(str, enum.Enum):
    brute_force  = "brute_force"
    port_scan    = "port_scan"
    sql_injection = "sql_injection"
    c2_beacon    = "c2_beacon"
    ddos         = "ddos"
    anomaly      = "anomaly"
    clean        = "clean"


class UploadStatus(str, enum.Enum):
    pending    = "pending"
    processing = "processing"
    done       = "done"
    failed     = "failed"


# ── User ─────────────────────────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str]           = mapped_column(String(255), unique=True, index=True, nullable=False)
    name: Mapped[str]            = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    provider: Mapped[LoginProvider]        = mapped_column(Enum(LoginProvider), default=LoginProvider.local)
    provider_id: Mapped[Optional[str]]     = mapped_column(String(255), nullable=True)
    avatar_url: Mapped[Optional[str]]      = mapped_column(String(512), nullable=True)
    role: Mapped[str]            = mapped_column(String(50), default="analyst")
    is_active: Mapped[bool]      = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # relationships
    log_uploads: Mapped[list["LogUpload"]] = relationship(back_populates="user")
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(back_populates="user")


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int]         = mapped_column(Integer, primary_key=True)
    token: Mapped[str]      = mapped_column(String(512), unique=True, index=True)
    user_id: Mapped[int]    = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked: Mapped[bool]   = mapped_column(Boolean, default=False)

    user: Mapped["User"]    = relationship(back_populates="refresh_tokens")


# ── Log Upload ────────────────────────────────────────────────────────────────

class LogUpload(Base):
    __tablename__ = "log_uploads"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int]         = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    filename: Mapped[str]        = mapped_column(String(512))
    original_filename: Mapped[str] = mapped_column(String(512))
    file_size: Mapped[int]       = mapped_column(Integer)
    log_type: Mapped[str]        = mapped_column(String(50))   # auth | firewall | web | dns
    status: Mapped[UploadStatus] = mapped_column(Enum(UploadStatus), default=UploadStatus.pending)
    row_count: Mapped[Optional[int]]      = mapped_column(Integer, nullable=True)
    threat_count: Mapped[Optional[int]]   = mapped_column(Integer, nullable=True)
    risk_score: Mapped[Optional[float]]   = mapped_column(Float, nullable=True)
    error_message: Mapped[Optional[str]]  = mapped_column(Text, nullable=True)
    uploaded_at: Mapped[datetime]         = mapped_column(DateTime, default=datetime.utcnow)
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[Optional["User"]]        = relationship(back_populates="log_uploads")
    threats: Mapped[list["ThreatEvent"]]  = relationship(back_populates="upload")
    report: Mapped[Optional["IncidentReport"]] = relationship(back_populates="upload", uselist=False)


# ── Threat Event ──────────────────────────────────────────────────────────────

class ThreatEvent(Base):
    __tablename__ = "threat_events"

    id: Mapped[int]               = mapped_column(Integer, primary_key=True, index=True)
    upload_id: Mapped[int]        = mapped_column(ForeignKey("log_uploads.id", ondelete="CASCADE"))
    source_ip: Mapped[Optional[str]]   = mapped_column(String(45), nullable=True)
    dest_ip: Mapped[Optional[str]]     = mapped_column(String(45), nullable=True)
    threat_type: Mapped[ThreatType]    = mapped_column(Enum(ThreatType))
    severity: Mapped[SeverityLevel]    = mapped_column(Enum(SeverityLevel))
    confidence: Mapped[float]          = mapped_column(Float)
    anomaly_score: Mapped[float]       = mapped_column(Float)
    shap_values: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    raw_row: Mapped[Optional[dict]]    = mapped_column(JSON, nullable=True)
    timestamp: Mapped[Optional[str]]   = mapped_column(String(100), nullable=True)
    mitre: Mapped[Optional[dict]]     = mapped_column(JSON, nullable=True)
    detected_at: Mapped[datetime]      = mapped_column(DateTime, default=datetime.utcnow)

    upload: Mapped["LogUpload"]        = relationship(back_populates="threats")


# ── Incident Report ───────────────────────────────────────────────────────────

class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id: Mapped[int]              = mapped_column(Integer, primary_key=True, index=True)
    upload_id: Mapped[int]       = mapped_column(ForeignKey("log_uploads.id", ondelete="CASCADE"), unique=True)
    title: Mapped[str]           = mapped_column(String(512))
    executive_summary: Mapped[str] = mapped_column(Text)
    threat_breakdown: Mapped[str]  = mapped_column(Text)
    shap_explanation: Mapped[str]  = mapped_column(Text)
    recommendations: Mapped[str]   = mapped_column(Text)
    risk_score: Mapped[float]      = mapped_column(Float)
    severity: Mapped[SeverityLevel] = mapped_column(Enum(SeverityLevel))
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    upload: Mapped["LogUpload"]    = relationship(back_populates="report")


# ── Chat History ──────────────────────────────────────────────────────────────

class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id: Mapped[int]         = mapped_column(Integer, primary_key=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    session_id: Mapped[str] = mapped_column(String(100), index=True)
    role: Mapped[str]       = mapped_column(String(20))   # user | assistant
    content: Mapped[str]    = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class IPIntelCache(Base):
    __tablename__ = "ip_intel_cache"

    id: Mapped[int]         = mapped_column(Integer, primary_key=True)
    ip: Mapped[str]         = mapped_column(String(45), unique=True, index=True)
    virustotal: Mapped[dict] = mapped_column(JSON)
    abuseipdb: Mapped[dict]  = mapped_column(JSON)
    cached_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id: Mapped[int]         = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int]    = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str]       = mapped_column(String(100))
    condition: Mapped[dict]  = mapped_column(JSON)
    action: Mapped[str]     = mapped_column(String(50))
    webhook_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    is_active: Mapped[bool]  = mapped_column(Boolean, default=True)
    triggered_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AlertTrigger(Base):
    __tablename__ = "alert_triggers"

    id: Mapped[int]         = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[int]    = mapped_column(ForeignKey("alert_rules.id", ondelete="CASCADE"))
    threat_event_id: Mapped[int] = mapped_column(ForeignKey("threat_events.id", ondelete="CASCADE"))
    snapshot: Mapped[dict]  = mapped_column(JSON)
    triggered_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
