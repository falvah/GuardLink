"""Store OpenPhish indicators and their use in check history."""

import sqlalchemy as sa
from alembic import op

revision = "0003_openphish"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "openphish_urls",
        sa.Column("url_id", sa.Integer(), sa.ForeignKey("urls.id"), primary_key=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.add_column("url_checks", sa.Column("openphish_status", sa.String(12), nullable=True))
    op.create_check_constraint(
        "check_openphish_status", "url_checks", "openphish_status IN ('match', 'no_match', 'no_feed')"
    )


def downgrade():
    op.drop_constraint("check_openphish_status", "url_checks", type_="check")
    op.drop_column("url_checks", "openphish_status")
    op.drop_table("openphish_urls")
