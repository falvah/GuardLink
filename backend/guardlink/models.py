from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    column,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def timestamp():
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="user_role"),
        Index("uq_user_username_folded", func.lower(column("username")), unique=True),
        Index("uq_user_email_folded", func.lower(column("email")), unique=True),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(32))
    email: Mapped[str] = mapped_column(String(254))
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(8), default="user", server_default="user")
    active: Mapped[bool] = mapped_column(default=True, server_default="true")
    created_at: Mapped[datetime] = timestamp()


class LoginSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = timestamp()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Url(Base):
    __tablename__ = "urls"
    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(2048), unique=True)
    created_at: Mapped[datetime] = timestamp()


class OfficialDomain(Base):
    __tablename__ = "official_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    source: Mapped[str] = mapped_column(String(24))


class FeedSource(Base):
    __tablename__ = "feed_sources"
    code: Mapped[str] = mapped_column(String(32), primary_key=True)
    attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    snapshot_ready: Mapped[bool] = mapped_column(default=False, server_default="false")


class FeedUrl(Base):
    __tablename__ = "feed_urls"
    source: Mapped[str] = mapped_column(ForeignKey("feed_sources.code"), primary_key=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id"), primary_key=True, index=True)
    imported_at: Mapped[datetime] = timestamp()


class UrlCheck(Base):
    __tablename__ = "url_checks"
    __table_args__ = (
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="check_score"),
        CheckConstraint("(user_id IS NULL) <> (guest_hash IS NULL)", name="check_owner"),
        Index("ix_check_user_recent", "user_id", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    guest_hash: Mapped[str | None] = mapped_column(String(64))
    risk_score: Mapped[int]
    local_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = timestamp()


class CheckReason(Base):
    __tablename__ = "check_reasons"
    __table_args__ = (
        UniqueConstraint("check_id", "reason_code"),
        CheckConstraint("score_contribution BETWEEN 0 AND 100", name="reason_score"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    check_id: Mapped[UUID] = mapped_column(ForeignKey("url_checks.id", ondelete="CASCADE"))
    reason_code: Mapped[str] = mapped_column(String(48))
    description: Mapped[str] = mapped_column(Text)
    score_contribution: Mapped[int]


class Threat(Base):
    __tablename__ = "threats"
    __table_args__ = (
        CheckConstraint("type IN ('phishing', 'malware', 'fraud', 'other')", name="threat_type"),
        CheckConstraint("source IN ('community', 'admin', 'demo', 'phishing_db')", name="threat_source"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id"), unique=True)
    reported_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    type: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = timestamp()


class ThreatStatus(Base):
    __tablename__ = "threat_status_history"
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'confirmed', 'rejected')", name="threat_status"),
        CheckConstraint("NOT published OR status = 'confirmed'", name="threat_published"),
        Index("ix_threat_event_latest", "threat_id", "id"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id"))
    status: Mapped[str] = mapped_column(String(12))
    comment: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[bool] = mapped_column(default=False, server_default="false")
    changed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = timestamp()


class Achievement(Base):
    __tablename__ = "achievements"
    __table_args__ = (
        UniqueConstraint("condition_type", "condition_value"),
        CheckConstraint("condition_type IN ('checks', 'confirmed')", name="achievement_condition"),
        CheckConstraint("condition_value > 0 AND xp_reward >= 0", name="achievement_values"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text)
    icon: Mapped[str] = mapped_column(String(24))
    xp_reward: Mapped[int]
    condition_type: Mapped[str] = mapped_column(String(12))
    condition_value: Mapped[int]


class UserAchievement(Base):
    __tablename__ = "user_achievements"
    __table_args__ = (
        UniqueConstraint("user_id", "achievement_id"),
        CheckConstraint("xp_awarded >= 0", name="achievement_xp"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    achievement_id: Mapped[int] = mapped_column(ForeignKey("achievements.id"))
    xp_awarded: Mapped[int]
    unlocked_at: Mapped[datetime] = timestamp()


class ThreatReward(Base):
    __tablename__ = "threat_xp_rewards"
    __table_args__ = (CheckConstraint("amount > 0", name="threat_xp_positive"),)
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id"), primary_key=True)
    amount: Mapped[int]
    created_at: Mapped[datetime] = timestamp()


class AuditAction(Base):
    __tablename__ = "audit_actions"
    code: Mapped[str] = mapped_column(String(48), primary_key=True)
    target_type: Mapped[str] = mapped_column(String(16))


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(ForeignKey("audit_actions.code"), index=True)
    target_id: Mapped[int | None]
    created_at: Mapped[datetime] = timestamp()


class RateBucket(Base):
    __tablename__ = "rate_buckets"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    window_start: Mapped[int] = mapped_column(BigInteger, primary_key=True, index=True)
    hits: Mapped[int]


class CheckLocalEvidence(Base):
    __tablename__ = "check_local_evidence"
    check_id: Mapped[UUID] = mapped_column(
        ForeignKey("url_checks.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[int] = mapped_column(ForeignKey("threat_status_history.id"), index=True)


class CheckFeedResult(Base):
    __tablename__ = "check_feed_results"
    __table_args__ = (
        CheckConstraint("status IN ('match', 'no_match', 'no_feed')", name="check_feed_status"),
    )
    check_id: Mapped[UUID] = mapped_column(
        ForeignKey("url_checks.id", ondelete="CASCADE"), primary_key=True
    )
    source: Mapped[str] = mapped_column(ForeignKey("feed_sources.code"), primary_key=True)
    status: Mapped[str] = mapped_column(String(12))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cached: Mapped[bool] = mapped_column(default=False)


class ThreatEvidence(Base):
    __tablename__ = "threat_evidence"
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id", ondelete="CASCADE"), primary_key=True)
    check_id: Mapped[UUID] = mapped_column(ForeignKey("url_checks.id"), unique=True)
