"""Normalize optional evidence and refresh relationships.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "check_local_evidence",
        sa.Column(
            "check_id", sa.Uuid(), sa.ForeignKey("url_checks.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("event_id", sa.BigInteger(), sa.ForeignKey("threat_status_history.id"), nullable=False),
    )
    op.create_index("ix_check_local_evidence_event_id", "check_local_evidence", ["event_id"])
    op.create_table(
        "check_vt_evidence",
        sa.Column(
            "check_id", sa.Uuid(), sa.ForeignKey("url_checks.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("scan_ref_id", sa.Integer(), sa.ForeignKey("virustotal_scans.id"), nullable=False),
    )
    op.create_index("ix_check_vt_evidence_scan_ref_id", "check_vt_evidence", ["scan_ref_id"])
    op.create_table(
        "check_refreshes",
        sa.Column("original_id", sa.Uuid(), sa.ForeignKey("url_checks.id"), primary_key=True),
        sa.Column("successor_id", sa.Uuid(), sa.ForeignKey("url_checks.id"), unique=True, nullable=False),
        sa.CheckConstraint("original_id <> successor_id", name="check_refresh_distinct"),
    )
    op.create_table(
        "threat_evidence",
        sa.Column(
            "threat_id", sa.Integer(), sa.ForeignKey("threats.id", ondelete="CASCADE"), primary_key=True
        ),
        sa.Column("check_id", sa.Uuid(), sa.ForeignKey("url_checks.id"), unique=True, nullable=False),
    )
    op.execute(
        "INSERT INTO check_local_evidence SELECT id, local_event_id FROM url_checks WHERE local_event_id IS NOT NULL"
    )
    op.execute(
        "INSERT INTO check_vt_evidence SELECT id, vt_scan_id FROM url_checks WHERE vt_scan_id IS NOT NULL"
    )
    op.execute(
        "INSERT INTO check_refreshes SELECT refreshed_from_id, id FROM url_checks WHERE refreshed_from_id IS NOT NULL"
    )
    op.execute(
        "INSERT INTO threat_evidence SELECT id, evidence_check_id FROM threats WHERE evidence_check_id IS NOT NULL"
    )
    op.drop_column("threats", "evidence_check_id")
    for column in ("local_event_id", "vt_scan_id", "refreshed_from_id"):
        op.drop_column("url_checks", column)


def downgrade():
    op.add_column("url_checks", sa.Column("local_event_id", sa.BigInteger()))
    op.add_column("url_checks", sa.Column("vt_scan_id", sa.Integer()))
    op.add_column("url_checks", sa.Column("refreshed_from_id", sa.Uuid()))
    op.add_column("threats", sa.Column("evidence_check_id", sa.Uuid()))
    op.create_foreign_key(
        "fk_check_local_event", "url_checks", "threat_status_history", ["local_event_id"], ["id"]
    )
    op.create_foreign_key(
        "url_checks_vt_scan_id_fkey", "url_checks", "virustotal_scans", ["vt_scan_id"], ["id"]
    )
    op.create_foreign_key(
        "url_checks_refreshed_from_id_fkey", "url_checks", "url_checks", ["refreshed_from_id"], ["id"]
    )
    op.create_unique_constraint("url_checks_refreshed_from_id_key", "url_checks", ["refreshed_from_id"])
    op.create_foreign_key(
        "threats_evidence_check_id_fkey", "threats", "url_checks", ["evidence_check_id"], ["id"]
    )
    op.execute(
        "UPDATE url_checks u SET local_event_id = e.event_id FROM check_local_evidence e WHERE e.check_id = u.id"
    )
    op.execute(
        "UPDATE url_checks u SET vt_scan_id = e.scan_ref_id FROM check_vt_evidence e WHERE e.check_id = u.id"
    )
    op.execute(
        "UPDATE url_checks u SET refreshed_from_id = e.original_id FROM check_refreshes e WHERE e.successor_id = u.id"
    )
    op.execute(
        "UPDATE threats t SET evidence_check_id = e.check_id FROM threat_evidence e WHERE e.threat_id = t.id"
    )
    for table in ("threat_evidence", "check_refreshes", "check_vt_evidence", "check_local_evidence"):
        op.drop_table(table)
