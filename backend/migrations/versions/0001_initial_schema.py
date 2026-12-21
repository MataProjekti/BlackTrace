"""Initial BLACKTRACE schema.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None

# Enum definitions shared across tables.
MEMBERSHIP_ROLE = sa.Enum("owner", "admin", "analyst", "viewer", name="membershiprole")
ASSET_STATUS = sa.Enum("active", "inactive", "maintenance", "retired", name="assetstatus")
ASSET_CRITICALITY = sa.Enum("critical", "high", "medium", "low", name="assetcriticality")
VULNERABILITY_STATUS = sa.Enum(
    "new", "reviewed", "accepted", "remediated", name="vulnerabilitystatus"
)
SEVERITY = sa.Enum("critical", "high", "medium", "low", "info", name="severity")
INCIDENT_STATUS = sa.Enum("new", "in_progress", "resolved", "closed", name="incidentstatus")
SYNC_STATUS = sa.Enum("running", "success", "failed", name="syncstatus")
RELATIONSHIP_TYPE = sa.Enum(
    "network", "dependency", "ownership", "observed", name="relationshiptype"
)

ALL_ENUMS = (
    MEMBERSHIP_ROLE,
    ASSET_STATUS,
    ASSET_CRITICALITY,
    VULNERABILITY_STATUS,
    SEVERITY,
    INCIDENT_STATUS,
    SYNC_STATUS,
    RELATIONSHIP_TYPE,
)

UUID_PK = sa.UUID(as_uuid=True)


def _uuid_fk(
    name: str, target: str, *, ondelete: str = "CASCADE", nullable: bool = False
) -> sa.Column:
    return sa.Column(
        name,
        sa.UUID(as_uuid=True),
        sa.ForeignKey(target, ondelete=ondelete),
        nullable=nullable,
    )


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    ]


def upgrade() -> None:
    # Enum types are created first because multiple tables reference them.
    for enum in ALL_ENUMS:
        enum.create(op.get_bind(), checkfirst=True)

    # 1. organizations
    op.create_table(
        "organizations",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("slug", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        *_timestamps(),
        sa.UniqueConstraint("name", name="uq_organizations_name"),
        sa.UniqueConstraint("slug", name="uq_organizations_slug"),
    )

    # 2. users
    op.create_table(
        "users",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("full_name", sa.String(255), nullable=False),
        sa.Column("hashed_password", sa.String(1024), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_superuser", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("mfa_secret", sa.String(255), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    # 3. memberships
    op.create_table(
        "memberships",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("user_id", "users.id"),
        _uuid_fk("organization_id", "organizations.id"),
        sa.Column("role", MEMBERSHIP_ROLE, nullable=False),
        *_timestamps(),
        sa.UniqueConstraint(
            "user_id", "organization_id", name="uq_memberships_user_id_organization_id"
        ),
    )
    op.create_index("ix_memberships_organization_id", "memberships", ["organization_id"])

    # 4. assets
    op.create_table(
        "assets",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("asset_type", sa.String(100), nullable=False),
        sa.Column("status", ASSET_STATUS, nullable=False),
        sa.Column("criticality", ASSET_CRITICALITY, nullable=False),
        sa.Column("owner_team", sa.String(255), nullable=True),
        sa.Column("raw_source", postgresql.JSONB(), nullable=True),
        sa.Column("is_deleted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint(
            "organization_id", "hostname", name="uq_assets_organization_id_hostname"
        ),
    )
    op.create_index("ix_assets_organization_id", "assets", ["organization_id"])

    # 5. asset_software
    op.create_table(
        "asset_software",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("asset_id", "assets.id"),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("version", sa.String(128), nullable=True),
        sa.Column("vendor", sa.String(255), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("raw_source", postgresql.JSONB(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_asset_software_organization_id", "asset_software", ["organization_id"])

    # 6. cves (global reference data: no organization_id by design)
    op.create_table(
        "cves",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_vector", sa.String(255), nullable=True),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("raw_source", postgresql.JSONB(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("cve_id", name="uq_cves_cve_id"),
    )
    op.create_index("ix_cves_cve_id", "cves", ["cve_id"], unique=True)
    op.create_index("ix_cves_cvss_score", "cves", ["cvss_score"])

    # 7. cve_affected_products
    op.create_table(
        "cve_affected_products",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("cve_id", "cves.id"),
        sa.Column("vendor", sa.String(255), nullable=False),
        sa.Column("product", sa.String(255), nullable=False),
        sa.Column("version_range", sa.String(255), nullable=True),
        sa.Column("raw_source", postgresql.JSONB(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_cve_affected_products_cve_id", "cve_affected_products", ["cve_id"])

    # 8. asset_vulnerabilities
    op.create_table(
        "asset_vulnerabilities",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("asset_id", "assets.id"),
        _uuid_fk("cve_id", "cves.id"),
        sa.Column("status", VULNERABILITY_STATUS, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.String(2000), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint(
            "organization_id",
            "asset_id",
            "cve_id",
            name="uq_asset_vulnerabilities_org_asset_cve",
        ),
    )
    op.create_index(
        "ix_asset_vulnerabilities_organization_id", "asset_vulnerabilities", ["organization_id"]
    )
    op.create_index("ix_asset_vulnerabilities_status", "asset_vulnerabilities", ["status"])

    # 9. incidents
    op.create_table(
        "incidents",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("severity", SEVERITY, nullable=False),
        sa.Column("status", INCIDENT_STATUS, nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_deleted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_incidents_organization_id", "incidents", ["organization_id"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])

    # 10. incident_assets
    op.create_table(
        "incident_assets",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("incident_id", "incidents.id"),
        _uuid_fk("asset_id", "assets.id"),
        *_timestamps(),
        sa.UniqueConstraint(
            "incident_id", "asset_id", name="uq_incident_assets_incident_id_asset_id"
        ),
    )
    op.create_index("ix_incident_assets_organization_id", "incident_assets", ["organization_id"])

    # 11. incident_events
    op.create_table(
        "incident_events",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("incident_id", "incidents.id"),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("severity", SEVERITY, nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_incident_events_organization_id", "incident_events", ["organization_id"])

    # 12. comments
    op.create_table(
        "comments",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("incident_id", "incidents.id", nullable=True),
        _uuid_fk("asset_id", "assets.id", nullable=True),
        _uuid_fk("author_id", "users.id", ondelete="SET NULL", nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_comments_organization_id", "comments", ["organization_id"])

    # 13. audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("actor_id", "users.id", ondelete="SET NULL", nullable=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(100), nullable=False),
        sa.Column("resource_id", sa.UUID(as_uuid=True), nullable=True),
        sa.Column("changes", postgresql.JSONB(), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_audit_logs_organization_id", "audit_logs", ["organization_id"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    # 14. sync_runs
    op.create_table(
        "sync_runs",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id", nullable=True),
        sa.Column("source", sa.String(100), nullable=False),
        sa.Column("status", SYNC_STATUS, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "records_processed", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("raw_source", postgresql.JSONB(), nullable=True),
        *_timestamps(),
    )
    op.create_index("ix_sync_runs_organization_id", "sync_runs", ["organization_id"])

    # 15. asset_relationships
    op.create_table(
        "asset_relationships",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("source_asset_id", "assets.id"),
        _uuid_fk("target_asset_id", "assets.id"),
        sa.Column("relation_type", RELATIONSHIP_TYPE, nullable=False),
        sa.Column("protocol", sa.String(64), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint(
            "organization_id",
            "source_asset_id",
            "target_asset_id",
            "relation_type",
            name="uq_asset_relationships_org_src_tgt_type",
        ),
    )
    op.create_index(
        "ix_asset_relationships_organization_id", "asset_relationships", ["organization_id"]
    )

    # 16. asset_change_history
    op.create_table(
        "asset_change_history",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("asset_id", "assets.id"),
        _uuid_fk("changed_by", "users.id", ondelete="SET NULL", nullable=True),
        sa.Column("change_type", sa.String(100), nullable=False),
        sa.Column("changes", postgresql.JSONB(), nullable=True),
        *_timestamps(),
    )
    op.create_index(
        "ix_asset_change_history_organization_id", "asset_change_history", ["organization_id"]
    )

    # 17. security_events
    op.create_table(
        "security_events",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        sa.Column("is_simulated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("source", sa.String(50), nullable=False, server_default="sensor"),
        sa.Column("scenario_id", sa.String(100), nullable=True),
        sa.Column("severity", SEVERITY, nullable=False),
        sa.Column("mitre_tactic", sa.String(100), nullable=True),
        sa.Column("payload", postgresql.JSONB(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        *_timestamps(),
    )
    op.create_index("ix_security_events_organization_id", "security_events", ["organization_id"])
    op.create_index("ix_security_events_severity", "security_events", ["severity"])
    op.create_index("ix_security_events_created_at", "security_events", ["created_at"])

    # 18. refresh_tokens
    op.create_table(
        "refresh_tokens",
        sa.Column("id", UUID_PK, primary_key=True, server_default=sa.text("gen_random_uuid()")),
        _uuid_fk("organization_id", "organizations.id"),
        _uuid_fk("user_id", "users.id"),
        sa.Column("token_hash", sa.String(255), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),
    )
    op.create_index("ix_refresh_tokens_organization_id", "refresh_tokens", ["organization_id"])
    op.create_index("ix_refresh_tokens_token_hash", "refresh_tokens", ["token_hash"], unique=True)


def downgrade() -> None:
    # Drop tables in reverse dependency order.
    for table in (
        "refresh_tokens",
        "security_events",
        "asset_change_history",
        "asset_relationships",
        "sync_runs",
        "audit_logs",
        "comments",
        "incident_events",
        "incident_assets",
        "incidents",
        "asset_vulnerabilities",
        "cve_affected_products",
        "cves",
        "asset_software",
        "assets",
        "memberships",
        "users",
        "organizations",
    ):
        op.drop_table(table)

    for enum in reversed(ALL_ENUMS):
        enum.drop(op.get_bind(), checkfirst=True)
