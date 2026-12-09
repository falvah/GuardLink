"""initial_schema

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "achievements",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("icon", sa.String(length=24), nullable=False),
        sa.Column("xp_reward", sa.Integer(), nullable=False),
        sa.Column("condition_type", sa.String(length=12), nullable=False),
        sa.Column("condition_value", sa.Integer(), nullable=False),
        sa.CheckConstraint("condition_type IN ('checks', 'confirmed')", name="achievement_condition"),
        sa.CheckConstraint("condition_value > 0 AND xp_reward >= 0", name="achievement_values"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("condition_type", "condition_value"),
        sa.UniqueConstraint("name"),
    )
    op.create_table(
        "rate_buckets",
        sa.Column("key", sa.String(length=80), nullable=False),
        sa.Column("window_start", sa.BigInteger(), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("key", "window_start"),
    )
    op.create_index(op.f("ix_rate_buckets_window_start"), "rate_buckets", ["window_start"], unique=False)
    op.create_table(
        "urls",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("url"),
    )
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(length=32), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=8), server_default="user", nullable=False),
        sa.Column("active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("role IN ('user', 'admin')", name="user_role"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("uq_user_email_folded", "users", [sa.literal_column("lower(email)")], unique=True)
    op.create_index("uq_user_username_folded", "users", [sa.literal_column("lower(username)")], unique=True)
    op.create_table(
        "virustotal_scans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("url_id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.String(length=256), nullable=False),
        sa.Column("malicious", sa.Integer(), nullable=False),
        sa.Column("suspicious", sa.Integer(), nullable=False),
        sa.Column("harmless", sa.Integer(), nullable=False),
        sa.Column("undetected", sa.Integer(), nullable=False),
        sa.Column("scan_date", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "fetched_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            "malicious >= 0 AND suspicious >= 0 AND harmless >= 0 AND undetected >= 0", name="vt_counts"
        ),
        sa.ForeignKeyConstraint(
            ["url_id"],
            ["urls.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("url_id", "scan_id", "scan_date"),
    )
    op.create_table(
        "url_checks",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("url_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("guest_hash", sa.String(length=64), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("local_event_id", sa.BigInteger(), nullable=True),
        sa.Column("vt_scan_id", sa.Integer(), nullable=True),
        sa.Column("vt_status", sa.String(length=24), nullable=False),
        sa.Column("vt_analysis_id", sa.String(length=256), nullable=True),
        sa.Column("refreshed_from_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("(user_id IS NULL) <> (guest_hash IS NULL)", name="check_owner"),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="check_score"),
        sa.ForeignKeyConstraint(
            ["refreshed_from_id"],
            ["url_checks.id"],
        ),
        sa.ForeignKeyConstraint(
            ["url_id"],
            ["urls.id"],
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(
            ["vt_scan_id"],
            ["virustotal_scans.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("refreshed_from_id"),
    )
    op.create_index("ix_check_user_recent", "url_checks", ["user_id", "created_at", "id"], unique=False)
    op.create_index(op.f("ix_url_checks_url_id"), "url_checks", ["url_id"], unique=False)
    op.create_table(
        "threats",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("url_id", sa.Integer(), nullable=False),
        sa.Column("reported_by", sa.Integer(), nullable=True),
        sa.Column("evidence_check_id", sa.Uuid(), nullable=True),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("source IN ('community', 'admin', 'demo')", name="threat_source"),
        sa.CheckConstraint("type IN ('phishing', 'malware', 'fraud', 'other')", name="threat_type"),
        sa.ForeignKeyConstraint(
            ["evidence_check_id"],
            ["url_checks.id"],
        ),
        sa.ForeignKeyConstraint(
            ["reported_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(
            ["url_id"],
            ["urls.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("url_id"),
    )
    op.create_index(op.f("ix_threats_reported_by"), "threats", ["reported_by"], unique=False)
    op.create_table(
        "threat_status_history",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("threat_id", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("published", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("changed_by", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("NOT published OR status = 'confirmed'", name="threat_published"),
        sa.CheckConstraint("status IN ('pending', 'confirmed', 'rejected')", name="threat_status"),
        sa.ForeignKeyConstraint(
            ["changed_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["threats.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_threat_event_latest", "threat_status_history", ["threat_id", "id"], unique=False)
    op.create_table(
        "audit_events",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("action", sa.String(length=48), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["users.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_audit_events_action"), "audit_events", ["action"], unique=False)
    op.create_table(
        "check_reasons",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("check_id", sa.Uuid(), nullable=False),
        sa.Column("reason_code", sa.String(length=48), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("score_contribution", sa.Integer(), nullable=False),
        sa.CheckConstraint("score_contribution BETWEEN 0 AND 100", name="reason_score"),
        sa.ForeignKeyConstraint(["check_id"], ["url_checks.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("check_id", "reason_code"),
    )
    op.create_table(
        "sessions",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("token_hash"),
    )
    op.create_index(op.f("ix_sessions_expires_at"), "sessions", ["expires_at"], unique=False)
    op.create_index(op.f("ix_sessions_user_id"), "sessions", ["user_id"], unique=False)
    op.create_table(
        "threat_xp_rewards",
        sa.Column("threat_id", sa.Integer(), nullable=False),
        sa.Column("amount", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("amount > 0", name="threat_xp_positive"),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["threats.id"],
        ),
        sa.PrimaryKeyConstraint("threat_id"),
    )
    op.create_table(
        "user_achievements",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("achievement_id", sa.Integer(), nullable=False),
        sa.Column("xp_awarded", sa.Integer(), nullable=False),
        sa.Column(
            "unlocked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint("xp_awarded >= 0", name="achievement_xp"),
        sa.ForeignKeyConstraint(
            ["achievement_id"],
            ["achievements.id"],
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "achievement_id"),
    )
    op.create_foreign_key(
        "fk_check_local_event", "url_checks", "threat_status_history", ["local_event_id"], ["id"]
    )
    op.execute("""
        CREATE FUNCTION guardlink_keep_reporter() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.reported_by IS DISTINCT FROM OLD.reported_by THEN
                RAISE EXCEPTION 'A threat reporter is immutable';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE TRIGGER threat_reporter_immutable
        BEFORE UPDATE OF reported_by ON threats
        FOR EACH ROW EXECUTE FUNCTION guardlink_keep_reporter();
    """)
    achievements = sa.table(
        "achievements",
        *(
            sa.column(name)
            for name in ("name", "description", "icon", "xp_reward", "condition_type", "condition_value")
        ),
    )
    op.bulk_insert(
        achievements,
        [
            {
                "name": name,
                "description": detail,
                "icon": icon,
                "xp_reward": 0,
                "condition_type": metric,
                "condition_value": value,
            }
            for name, detail, icon, metric, value in [
                ("Первый шаг", "Выполните первую проверку ссылки.", "scan", "checks", 1),
                (
                    "Первое обнаружение",
                    "Отправьте первую угрозу, которую подтвердит модератор.",
                    "flag",
                    "confirmed",
                    1,
                ),
                ("Охотник за фишингом", "Получите подтверждение 10 угроз.", "radar", "confirmed", 10),
                ("Цифровой защитник", "Получите подтверждение 50 угроз.", "shield", "confirmed", 50),
                ("Аналитик", "Выполните 100 проверок ссылок.", "chart", "checks", 100),
                ("Страж интернета", "Получите подтверждение 100 угроз.", "award", "confirmed", 100),
            ]
        ],
    )


def downgrade():
    op.execute("DROP TRIGGER threat_reporter_immutable ON threats")
    op.execute("DROP FUNCTION guardlink_keep_reporter()")
    op.drop_constraint("fk_check_local_event", "url_checks", type_="foreignkey")
    op.drop_table("user_achievements")
    op.drop_table("threat_xp_rewards")
    op.drop_table("sessions")
    op.drop_table("check_reasons")
    op.drop_table("audit_events")
    op.drop_table("threat_status_history")
    op.drop_table("threats")
    op.drop_table("url_checks")
    op.drop_table("virustotal_scans")
    op.drop_table("users")
    op.drop_table("urls")
    op.drop_table("rate_buckets")
    op.drop_table("achievements")
