"""Phase 4-11 platform schema: integrations, correlation, incidents, simulator, reports.

Adds the new tables and columns required by NVD/CISA sync, correlation and
priority scoring, the incident workflow, the simulator/alerts/events pipeline,
security score snapshots and generated reports.

Revision ID: 0003_platform_features
Revises: 0002_auth_hardening
Create Date: 2026-12-18
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import context, op

from app.models import Base
import app.models  # noqa: F401  (register all models on Base.metadata)

revision = "0003_platform_features"
down_revision = "0002_auth_hardening"
branch_labels = None
depends_on = None

# Tables created in 0001/0002.
EXISTING_TABLES = {
    "organizations",
    "users",
    "memberships",
    "assets",
    "asset_software",
    "cves",
    "cve_affected_products",
    "asset_vulnerabilities",
    "incidents",
    "incident_assets",
    "incident_events",
    "comments",
    "audit_logs",
    "sync_runs",
    "asset_relationships",
    "asset_change_history",
    "security_events",
    "refresh_tokens",
    "mfa_recovery_codes",
}

NEW_TABLES = [
    "alerts",
    "asset_vulnerability_history",
    "config_findings",
    "generated_reports",
    "incident_vulnerabilities",
    "security_score_snapshots",
    "simulator_runs",
]

# Columns added to tables that already exist in 0001/0002.
ADD_COLUMNS: dict[str, list[str]] = {
    "asset_software": ["cpe", "part"],
    "asset_vulnerabilities": [
        "accepted_justification",
        "accepted_until",
        "match_confidence",
        "match_reason",
        "priority_components",
        "priority_score",
        "remediated_at",
        "reviewed_at",
        "sla_due_at",
        "source_software_id",
    ],
    "assets": ["description", "environment", "is_internet_facing", "is_simulated", "os"],
    "audit_logs": ["request_id", "user_agent"],
    "cve_affected_products": [
        "cpe_criteria",
        "part",
        "version",
        "version_end_excluding",
        "version_end_including",
        "version_start_excluding",
        "version_start_including",
        "vulnerable",
    ],
    "cves": [
        "cvss_v2_score",
        "cvss_v2_vector",
        "cvss_version",
        "cwe_ids",
        "kev_date_added",
        "kev_due_date",
        "kev_ransomware_use",
        "kev_required_action",
        "modified_at",
        "published_at",
        "references",
        "severity",
        "source",
        "vuln_status",
    ],
    "incident_events": ["actor_id"],
    "incidents": [
        "assignee_id",
        "category",
        "contained_at",
        "is_simulated",
        "mitre_tactics",
        "reporter_id",
        "resolution_summary",
        "source",
    ],
    "organizations": ["settings"],
    "security_events": ["asset_id", "event_type", "mitre_technique", "run_id"],
    "sync_runs": ["created_count", "failed_count", "updated_count"],
}

EXISTING_ENUMS = {
    "membershiprole",
    "assetstatus",
    "assetcriticality",
    "vulnerabilitystatus",
    "severity",
    "incidentstatus",
    "syncstatus",
    "relationshiptype",
}

ENUM_ADDITIONS: dict[str, list[str]] = {
    "assetstatus": ["degraded"],
    "vulnerabilitystatus": ["needs_review"],
    "incidentstatus": ["open", "investigating", "contained"],
}

FALLBACK_DEFAULTS = {
    sa.Boolean: sa.text("false"),
    sa.String: sa.text("''"),
    sa.Text: sa.text("''"),
}


def _copy_type(col_type: sa.types.TypeEngine, *, create_type: bool) -> sa.types.TypeEngine:
    if isinstance(col_type, sa.Enum):
        return sa.Enum(
            *col_type.enums,
            name=col_type.name,
            native_enum=True,
            create_type=create_type,
            validate_strings=False,
        )
    return col_type


def _copy_column(col: sa.Column, *, create_type: bool) -> sa.Column:
    args = []
    for fk in col.foreign_keys:
        args.append(sa.ForeignKey(fk.target_fullname, ondelete=fk.ondelete))
    kwargs: dict[str, object] = {
        "nullable": col.nullable,
        "primary_key": col.primary_key,
    }
    if col.unique:
        kwargs["unique"] = True
    if col.index:
        kwargs["index"] = True
    if col.server_default is not None:
        kwargs["server_default"] = col.server_default
    elif not col.nullable and not col.primary_key:
        for py_type, default in FALLBACK_DEFAULTS.items():
            if isinstance(col.type, py_type):
                kwargs["server_default"] = default
                break
        else:
            if isinstance(col.type, sa.DateTime):
                kwargs["server_default"] = sa.func.now()
            elif isinstance(col.type, sa.Integer):
                kwargs["server_default"] = sa.text("0")
    if col.comment is not None:
        kwargs["comment"] = col.comment
    return sa.Column(col.name, _copy_type(col.type, create_type=create_type), *args, **kwargs)


def _new_enum_types() -> dict[str, tuple[str, ...]]:
    found: dict[str, tuple[str, ...]] = {}
    for tname in NEW_TABLES:
        table = Base.metadata.tables[tname]
        for col in table.columns:
            if isinstance(col.type, sa.Enum):
                found.setdefault(col.type.name, tuple(col.type.enums))
    for name, values in ENUM_ADDITIONS.items():
        merged = list(found.get(name, ()))
        for value in values:
            if value not in merged:
                merged.append(value)
        found[name] = tuple(merged)
    return found


def upgrade() -> None:
    bind = op.get_bind()
    offline = context.is_offline_mode()
    is_pg = offline or bind.dialect.name == "postgresql"

    if offline:
        present_tables = set(EXISTING_TABLES)
    else:
        inspector = sa.inspect(bind)
        present_tables = set(inspector.get_table_names())

    # 1. New enum types (and added values on existing types) for PostgreSQL.
    if is_pg:
        for name, values in _new_enum_types().items():
            if name in EXISTING_ENUMS:
                for value in values:
                    op.execute(f"ALTER TYPE {name} ADD VALUE IF NOT EXISTS '{value}'")
            else:
                sa.Enum(*values, name=name, native_enum=True).create(bind, checkfirst=True)

    # 2. Create new tables.
    for tname in NEW_TABLES:
        if tname in present_tables:
            continue
        table = Base.metadata.tables[tname]
        columns = [_copy_column(c, create_type=False) for c in table.columns]
        constraints = []
        for constraint in table.constraints:
            if isinstance(constraint, sa.UniqueConstraint):
                constraints.append(
                    sa.UniqueConstraint(*[c.name for c in constraint.columns], name=constraint.name)
                )
            elif isinstance(constraint, sa.CheckConstraint):
                constraints.append(sa.CheckConstraint(constraint.sqltext, name=constraint.name))
        op.create_table(tname, *columns, *constraints)
        for index in sorted(table.indexes, key=lambda i: i.name or ""):
            op.create_index(
                index.name or f"ix_{tname}_{'_'.join(c.name for c in index.columns)}",
                tname,
                [c.name for c in index.columns],
                unique=index.unique,
            )

    # 3. Add missing columns to pre-existing tables.
    for tname, col_names in ADD_COLUMNS.items():
        table = Base.metadata.tables[tname]
        if not offline:
            existing_cols = {c["name"] for c in inspector.get_columns(tname)}
        else:
            existing_cols = set()
        for cname in col_names:
            if cname in existing_cols:
                continue
            col = table.columns[cname]
            op.add_column(tname, _copy_column(col, create_type=False))
            for fk in col.foreign_keys:
                fk_name = fk.name or f"fk_{tname}_{cname}_{fk.target_fullname.split('.')[0]}"
                op.create_foreign_key(
                    fk_name,
                    tname,
                    fk.target_fullname.split(".")[0],
                    [cname],
                    [fk.target_fullname.split(".")[1]],
                    ondelete=fk.ondelete,
                )

    # 4. Simulated-label check constraint on security_events (added in the simulator phase).
    if is_pg:
        existing_checks: set[str] = set()
        if not offline:
            existing_checks = {c["name"] for c in inspector.get_check_constraints("security_events")}
        if "ck_security_events_simulated_label_required" not in existing_checks:
            op.create_check_constraint(
                "simulated_label_required",
                "security_events",
                "(source = 'simulator' AND is_simulated = true) OR (source <> 'simulator')",
            )

        # 5. Trigram search index on CVE descriptions (used by vulnerability search).
        op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_cves_description_trgm "
            "ON cves USING gin (description gin_trgm_ops)"
        )

        # 6. Audit log append-only enforcement (block UPDATE and DELETE).
        op.execute(
            """
            CREATE OR REPLACE FUNCTION blacktrace_audit_logs_append_only()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'audit_logs is append-only';
            END;
            $$ LANGUAGE plpgsql
            """
        )
        for trigger_name, event in (
            ("trg_audit_logs_no_update", "UPDATE"),
            ("trg_audit_logs_no_delete", "DELETE"),
        ):
            op.execute(
                f"DROP TRIGGER IF EXISTS {trigger_name} ON audit_logs; "
                f"CREATE TRIGGER {trigger_name} BEFORE {event} ON audit_logs "
                f"FOR EACH ROW EXECUTE FUNCTION blacktrace_audit_logs_append_only()"
            )


def downgrade() -> None:
    bind = op.get_bind()
    offline = context.is_offline_mode()
    is_pg = offline or bind.dialect.name == "postgresql"

    if is_pg:
        op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs")
        op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs")
        op.execute("DROP FUNCTION IF EXISTS blacktrace_audit_logs_append_only()")
        op.execute("DROP INDEX IF EXISTS ix_cves_description_trgm")
        op.execute(
            "ALTER TABLE security_events DROP CONSTRAINT IF EXISTS ck_security_events_simulated_label_required"
        )

    for tname, col_names in ADD_COLUMNS.items():
        table = Base.metadata.tables[tname]
        for cname in reversed(col_names):
            col = table.columns[cname]
            for fk in col.foreign_keys:
                fk_name = fk.name or f"fk_{tname}_{cname}_{fk.target_fullname.split('.')[0]}"
                op.drop_constraint(fk_name, tname, type_="foreignkey")
            op.drop_column(tname, cname)

    for tname in reversed(NEW_TABLES):
        table = Base.metadata.tables[tname]
        for index in sorted(table.indexes, key=lambda i: i.name or "", reverse=True):
            op.drop_index(index.name or f"ix_{tname}_{'_'.join(c.name for c in index.columns)}", table_name=tname)
        op.drop_table(tname)

    if is_pg:
        for name in _new_enum_types():
            if name not in EXISTING_ENUMS:
                op.execute(f"DROP TYPE IF EXISTS {name}")
