"""Expand the offline official domain catalogue and record provenance."""

import csv
from pathlib import Path

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import insert

revision = "0008_official_domain_catalogue"
down_revision = "0007_public_threat_source"
branch_labels = None
depends_on = None

catalogue = sa.table("official_domains", sa.column("domain", sa.String), sa.column("source", sa.String))
snapshot = Path(__file__).resolve().parents[1] / "data" / "official_domains_0008.csv"


def upgrade():
    op.add_column(
        "official_domains",
        sa.Column("source", sa.String(24), nullable=False, server_default="bank_of_russia"),
    )
    op.alter_column("official_domains", "source", server_default=None)
    with snapshot.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    op.execute(insert(catalogue).values(rows).on_conflict_do_nothing(index_elements=["domain"]))


def downgrade():
    with snapshot.open(newline="", encoding="utf-8") as file:
        rows = [(row["domain"], row["source"]) for row in csv.DictReader(file)]
    op.execute(catalogue.delete().where(sa.tuple_(catalogue.c.domain, catalogue.c.source).in_(rows)))
    op.drop_column("official_domains", "source")
