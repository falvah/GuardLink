"""Identify catalogue entries selected from Phishing.Database."""

from alembic import op

revision = "0007_public_threat_source"
down_revision = "0006_official_domains"
branch_labels = None
depends_on = None


def upgrade():
    op.drop_constraint("threat_source", "threats", type_="check")
    op.create_check_constraint(
        "threat_source", "threats", "source IN ('community', 'admin', 'demo', 'phishing_db')"
    )


def downgrade():
    op.execute("UPDATE threats SET source = 'admin' WHERE source = 'phishing_db'")
    op.drop_constraint("threat_source", "threats", type_="check")
    op.create_check_constraint("threat_source", "threats", "source IN ('community', 'admin', 'demo')")
