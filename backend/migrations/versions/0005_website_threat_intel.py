"""Add website threat intelligence investigations, abuse reports, provider credentials and destination overrides.

Revision ID: 0005_website_threat_intel
Revises: 0004_platform_upgrade
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_website_threat_intel"
down_revision = "0004_platform_upgrade"
branch_labels = None
depends_on = None

JSONB = postgresql.JSONB(astext_type=sa.Text())


def _base_columns() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "website_investigations",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("final_url", sa.String(length=2048), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="completed"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_level", sa.String(length=20), nullable=False, server_default="unknown"),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("top_category", sa.String(length=64), nullable=True),
        sa.Column("top_category_label", sa.String(length=120), nullable=True),
        sa.Column("external_intel_consent", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("result", JSONB, nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=50), nullable=False, server_default="website_intel"),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        *_base_columns(),
    )
    op.create_index("ix_website_investigations_organization_id", "website_investigations", ["organization_id"])
    op.create_index("ix_website_investigations_hostname", "website_investigations", ["hostname"])
    op.create_index("ix_website_investigations_risk_level", "website_investigations", ["risk_level"])

    op.create_table(
        "abuse_reports",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("website_investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("abuse_type", sa.String(length=64), nullable=False),
        sa.Column("abuse_label", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="prepared"),
        sa.Column("destination_key", sa.String(length=80), nullable=True),
        sa.Column("destination_name", sa.String(length=160), nullable=True),
        sa.Column("destination_url", sa.String(length=1024), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("comments", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence", JSONB, nullable=True),
        sa.Column("attachments", JSONB, nullable=True),
        sa.Column("report", JSONB, nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=50), nullable=False, server_default="website_intel"),
        sa.Column("prepared_at", sa.DateTime(timezone=True), nullable=True),
        *_base_columns(),
    )
    op.create_index("ix_abuse_reports_organization_id", "abuse_reports", ["organization_id"])
    op.create_index("ix_abuse_reports_investigation_id", "abuse_reports", ["investigation_id"])

    op.create_table(
        "intel_provider_credentials",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider", sa.String(length=40), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("api_key_encrypted", sa.Text(), nullable=True),
        sa.Column("updated_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        *_base_columns(),
        sa.UniqueConstraint("organization_id", "provider", name="uq_intel_provider_credentials_org_provider"),
    )
    op.create_index("ix_intel_provider_credentials_organization_id", "intel_provider_credentials", ["organization_id"])

    op.create_table(
        "reporting_destination_overrides",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("destination_key", sa.String(length=80), nullable=False),
        sa.Column("url", sa.String(length=1024), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("note", sa.String(length=500), nullable=True),
        sa.Column("updated_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        *_base_columns(),
        sa.UniqueConstraint("organization_id", "destination_key", name="uq_reporting_destination_overrides_org_key"),
    )
    op.create_index("ix_reporting_destination_overrides_organization_id", "reporting_destination_overrides", ["organization_id"])


def downgrade() -> None:
    op.drop_index("ix_reporting_destination_overrides_organization_id", table_name="reporting_destination_overrides")
    op.drop_table("reporting_destination_overrides")
    op.drop_index("ix_intel_provider_credentials_organization_id", table_name="intel_provider_credentials")
    op.drop_table("intel_provider_credentials")
    op.drop_index("ix_abuse_reports_investigation_id", table_name="abuse_reports")
    op.drop_index("ix_abuse_reports_organization_id", table_name="abuse_reports")
    op.drop_table("abuse_reports")
    op.drop_index("ix_website_investigations_risk_level", table_name="website_investigations")
    op.drop_index("ix_website_investigations_hostname", table_name="website_investigations")
    op.drop_index("ix_website_investigations_organization_id", table_name="website_investigations")
    op.drop_table("website_investigations")
