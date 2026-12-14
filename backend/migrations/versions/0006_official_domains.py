"""Seed the official domain catalogue from the Bank of Russia register."""

import sqlalchemy as sa
from alembic import op

revision = "0006_official_domains"
down_revision = "0005_snapshot_audit"
branch_labels = None
depends_on = None

# https://cbr.ru/banking_sector/credit/cowebsites/ (2026-12-04)
BANK_DOMAINS = (
    "absolutbank.ru",
    "abr.ru",
    "akbars.ru",
    "akcept.ru",
    "akibank.ru",
    "alexbank.ru",
    "autofinancebank.ru",
    "avangard.ru",
    "aversbank.ru",
    "bank-hlynov.ru",
    "bankdomrf.ru",
    "bankofkazan.ru",
    "bankperm.ru",
    "bankuralsib.ru",
    "bbr.ru",
    "bcs-bank.ru",
    "bspb.ru",
    "bystrobank.ru",
    "ccb.ru",
    "centrinvest.ru",
    "chelindbank.ru",
    "cifra-bank.ru",
    "crediteurope.ru",
    "databank.ru",
    "energobank.ru",
    "euroalliance.ru",
    "expobank.ru",
    "finambank.ru",
    "forabank.ru",
    "genbank.ru",
    "ingobank.ru",
    "lanta.ru",
    "lockobank.ru",
    "metallinvestbank.ru",
    "mkb.ru",
    "modulbank.ru",
    "mtsbank.ru",
    "norvikbank.ru",
    "novikom.ru",
    "otpbank.ru",
    "psbank.ru",
    "rencredit.ru",
    "rostfinance.ru",
    "rsb.ru",
    "rshb.ru",
    "sdm.ru",
    "sinara.ru",
    "sovcombank.ru",
    "ubrr.ru",
    "unicreditbank.ru",
)


def upgrade():
    catalogue = op.create_table("official_domains", sa.Column("domain", sa.String(253), primary_key=True))
    op.bulk_insert(catalogue, [{"domain": domain} for domain in BANK_DOMAINS])


def downgrade():
    op.drop_table("official_domains")
