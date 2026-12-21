"""Add organization profile fields, forced password change flag, simulation history and website analyses.

Revision ID: 0004_platform_upgrade
Revises: 0003_platform_features
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_platform_upgrade"
down_revision = "0003_platform_features"
branch_labels = None
depends_on = None

JSONB = postgresql.JSONB(astext_type=sa.Text())


def upgrade() -> None:
    op.add_column("users", sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("organizations", sa.Column("description", sa.Text(), nullable=True))
    op.add_column("organizations", sa.Column("logo_url", sa.Text(), nullable=True))

    op.create_table(
        "simulation_sessions",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("module", sa.String(length=32), nullable=False),
        sa.Column("scenario_id", sa.String(length=120), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=True),
        sa.Column("difficulty", sa.String(length=20), nullable=False, server_default="beginner"),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="in_progress"),
        sa.Column("score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("elapsed_seconds", sa.Integer(), nullable=True),
        sa.Column("target_url", sa.String(length=2048), nullable=True),
        sa.Column("result", JSONB, nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("source", sa.String(length=50), nullable=False, server_default="simulator"),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_simulation_sessions_organization_id", "simulation_sessions", ["organization_id"])
    op.create_index("ix_simulation_sessions_module", "simulation_sessions", ["module"])

    op.create_table(
        "website_analyses",
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("scheme", sa.String(length=10), nullable=False),
        sa.Column("risk_level", sa.String(length=20), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("result", JSONB, nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=50), nullable=False, server_default="passive_http"),
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_website_analyses_organization_id", "website_analyses", ["organization_id"])
    op.create_index("ix_website_analyses_hostname", "website_analyses", ["hostname"])


def downgrade() -> None:
    op.drop_index("ix_website_analyses_hostname", table_name="website_analyses")
    op.drop_index("ix_website_analyses_organization_id", table_name="website_analyses")
    op.drop_table("website_analyses")
    op.drop_index("ix_simulation_sessions_module", table_name="simulation_sessions")
    op.drop_index("ix_simulation_sessions_organization_id", table_name="simulation_sessions")
    op.drop_table("simulation_sessions")
    op.drop_column("organizations", "logo_url")
    op.drop_column("organizations", "description")
    op.drop_column("users", "must_change_password")
