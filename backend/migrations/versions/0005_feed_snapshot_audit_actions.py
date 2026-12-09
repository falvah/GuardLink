"""Distinguish current feed snapshots and normalize the audit action catalogue."""

import sqlalchemy as sa
from alembic import op

revision = "0005_snapshot_audit"
down_revision = "0004_feed_sources"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "feed_sources", sa.Column("snapshot_ready", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.execute(
        "UPDATE feed_sources SET snapshot_ready = true WHERE code = 'openphish' AND updated_at IS NOT NULL"
    )
    op.execute("UPDATE feed_sources SET attempted_at = NULL WHERE code = 'phishing_database'")
    op.create_table(
        "audit_actions",
        sa.Column("code", sa.String(48), primary_key=True),
        sa.Column("target_type", sa.String(16), nullable=False),
    )
    # A UNION preserves legacy values and makes contradictory data fail atomically.
    op.execute("""
        INSERT INTO audit_actions (code, target_type)
        SELECT action, target_type FROM audit_events
        UNION
        SELECT code, target_type FROM (VALUES
            ('register', 'account'), ('login', 'account'), ('login_failed', 'account'),
            ('logout', 'account'), ('password_changed', 'account'), ('admin_provisioned', 'account'),
            ('user_user_active', 'account'), ('user_user_blocked', 'account'),
            ('user_admin_active', 'account'), ('user_admin_blocked', 'account'),
            ('threat_created', 'threat'), ('threat_pending', 'threat'),
            ('threat_confirmed', 'threat'), ('threat_rejected', 'threat')
        ) AS standard_actions(code, target_type)
    """)
    op.create_foreign_key("audit_events_action_fkey", "audit_events", "audit_actions", ["action"], ["code"])
    op.drop_column("audit_events", "target_type")


def downgrade():
    op.add_column("audit_events", sa.Column("target_type", sa.String(16)))
    op.execute("""
        UPDATE audit_events AS event SET target_type = action.target_type
        FROM audit_actions AS action WHERE action.code = event.action
    """)
    op.alter_column("audit_events", "target_type", nullable=False)
    op.drop_constraint("audit_events_action_fkey", "audit_events", type_="foreignkey")
    op.drop_table("audit_actions")
    op.drop_column("feed_sources", "snapshot_ready")
