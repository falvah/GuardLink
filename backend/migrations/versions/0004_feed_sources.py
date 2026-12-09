"""Store external URL feeds and preserve source outcomes per check."""

import sqlalchemy as sa
from alembic import op

revision = "0004_feed_sources"
down_revision = "0003_openphish"
branch_labels = None
depends_on = None


def upgrade():
    timestamp = sa.DateTime(timezone=True)
    op.create_table(
        "feed_sources",
        sa.Column("code", sa.String(32), primary_key=True),
        sa.Column("attempted_at", timestamp),
        sa.Column("updated_at", timestamp),
    )
    op.execute("""
        INSERT INTO feed_sources (code, updated_at)
        SELECT 'openphish', max(imported_at) FROM openphish_urls
        UNION ALL SELECT 'phishing_database', NULL
    """)
    op.create_table(
        "feed_urls",
        sa.Column("source", sa.String(32), sa.ForeignKey("feed_sources.code"), primary_key=True),
        sa.Column("url_id", sa.Integer(), sa.ForeignKey("urls.id"), primary_key=True),
        sa.Column("imported_at", timestamp, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_feed_urls_url_id", "feed_urls", ["url_id"])
    op.execute("INSERT INTO feed_urls SELECT 'openphish', url_id, imported_at FROM openphish_urls")
    op.create_table(
        "check_feed_results",
        sa.Column(
            "check_id", sa.Uuid(), sa.ForeignKey("url_checks.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("source", sa.String(32), sa.ForeignKey("feed_sources.code"), primary_key=True),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("updated_at", timestamp),
        sa.Column("cached", sa.Boolean(), nullable=False),
        sa.CheckConstraint("status IN ('match', 'no_match', 'no_feed')", name="check_feed_status"),
    )
    op.execute("""
        INSERT INTO check_feed_results (check_id, source, status, cached)
        SELECT id, 'openphish', openphish_status, false FROM url_checks
        WHERE openphish_status IS NOT NULL
    """)
    op.add_column("url_checks", sa.Column("local_updated_at", timestamp))
    op.execute("""
        UPDATE check_reasons SET reason_code = 'archive',
            description = 'Сохранённый вклад источника по прежним правилам оценки.'
        WHERE reason_code = 'vt'
    """)
    op.drop_table("openphish_urls")
    op.drop_table("check_refreshes")
    op.drop_table("check_vt_evidence")
    op.drop_table("virustotal_scans")
    for name in ("openphish_status", "vt_status", "vt_analysis_id"):
        op.drop_column("url_checks", name)


def downgrade():
    raise RuntimeError("Удалённые ответы прежней интеграции можно восстановить из резервной копии.")
