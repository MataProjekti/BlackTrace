from __future__ import annotations

from sqlalchemy import Uuid, inspect
from sqlalchemy.dialects.postgresql import JSONB

from app.models import Base
from app.models.asset import Asset
from app.models.membership import Membership
from app.models.security_event import SecurityEvent
from app.models.user import User

ALL_TABLES = {
    "organizations",
    "users",
    "memberships",
    "assets",
    "asset_software",
    "asset_relationships",
    "asset_change_history",
    "config_findings",
    "cves",
    "cve_affected_products",
    "asset_vulnerabilities",
    "asset_vulnerability_history",
    "incidents",
    "incident_assets",
    "incident_vulnerabilities",
    "incident_events",
    "comments",
    "audit_logs",
    "sync_runs",
    "security_events",
    "alerts",
    "simulator_runs",
    "security_score_snapshots",
    "generated_reports",
    "refresh_tokens",
    "mfa_recovery_codes",
    "simulation_sessions",
    "website_analyses",
    "website_investigations",
    "abuse_reports",
    "intel_provider_credentials",
    "reporting_destination_overrides",
}

NON_TENANT_TABLES = {"organizations", "cves", "cve_affected_products", "users", "sync_runs"}
TENANT_TABLES = ALL_TABLES - NON_TENANT_TABLES


def test_all_tables_registered() -> None:
    assert set(Base.metadata.tables.keys()) == ALL_TABLES


def test_tenant_tables_have_organization_id_index() -> None:
    for name in TENANT_TABLES:
        table = Base.metadata.tables[name]
        assert "organization_id" in table.columns, name
        assert any(index.name == f"ix_{name}_organization_id" for index in table.indexes), name


def test_uuid_primary_keys() -> None:
    for name, table in Base.metadata.tables.items():
        pk_columns = list(table.primary_key.columns)
        assert len(pk_columns) == 1, name
        assert isinstance(pk_columns[0].type, Uuid), name


def test_unique_constraints() -> None:
    def constrained_columns(table_name: str) -> set[frozenset[str]]:
        table = Base.metadata.tables[table_name]
        return {
            frozenset(column.name for column in getattr(constraint, "columns", []))
            for constraint in table.constraints
            if constraint.__class__.__name__ == "UniqueConstraint"
        }

    assert frozenset({"organization_id", "hostname"}) in constrained_columns("assets")
    assert frozenset({"user_id", "organization_id"}) in constrained_columns("memberships")
    assert frozenset({"cve_id"}) in constrained_columns("cves")
    assert frozenset({"organization_id", "asset_id", "cve_id"}) in constrained_columns("asset_vulnerabilities")
    assert frozenset({"organization_id", "snapshot_date"}) in constrained_columns("security_score_snapshots")


def test_jsonb_columns() -> None:
    assert isinstance(Base.metadata.tables["cves"].columns["raw_source"].type, JSONB)
    assert isinstance(Base.metadata.tables["security_events"].columns["payload"].type, JSONB)
    assert isinstance(Base.metadata.tables["asset_vulnerabilities"].columns["priority_components"].type, JSONB)
    assert isinstance(Base.metadata.tables["cve_affected_products"].columns["raw_source"].type, JSONB)


def test_required_indexes() -> None:
    def index_names(table_name: str) -> set[str]:
        return {index.name for index in Base.metadata.tables[table_name].indexes if index.name}

    assert "ix_cves_cve_id" in index_names("cves")
    assert "ix_cves_cvss_score" in index_names("cves")
    assert "ix_cves_severity" in index_names("cves")
    assert "ix_incidents_severity" in index_names("incidents")
    assert "ix_incidents_status" in index_names("incidents")
    assert "ix_security_events_created_at" in index_names("security_events")
    assert "ix_security_events_severity" in index_names("security_events")
    assert "ix_asset_vulnerabilities_status" in index_names("asset_vulnerabilities")


def test_enum_values() -> None:
    def enum_values(table_name: str, column_name: str) -> set[str]:
        column = Base.metadata.tables[table_name].columns[column_name]
        return set(getattr(column.type, "enums", []))

    assert enum_values("memberships", "role") == {"owner", "admin", "analyst", "viewer"}
    assert enum_values("incidents", "status") == {"open", "investigating", "contained", "resolved"}
    assert enum_values("incidents", "category") == {
        "malware",
        "phishing",
        "unauthorized_access",
        "data_exposure",
        "vulnerability_exploitation",
        "dos",
        "policy_violation",
        "other",
    }
    assert enum_values("asset_vulnerabilities", "status") == {
        "needs_review",
        "new",
        "reviewed",
        "accepted",
        "remediated",
    }
    assert enum_values("security_events", "severity") == {"critical", "high", "medium", "low", "info"}


def test_security_event_provenance_columns_and_check_constraint() -> None:
    columns = set(SecurityEvent.__table__.columns.keys())
    assert {
        "is_simulated",
        "source",
        "scenario_id",
        "severity",
        "mitre_tactic",
        "payload",
        "asset_id",
        "run_id",
        "event_type",
    } <= columns
    checks = [c.name for c in SecurityEvent.__table__.constraints if c.__class__.__name__ == "CheckConstraint"]
    assert any("simulated_label_required" in (name or "") for name in checks), checks


def test_cve_phase4_columns() -> None:
    columns = set(Base.metadata.tables["cves"].columns.keys())
    assert {
        "cve_id",
        "description",
        "published_at",
        "modified_at",
        "cvss_score",
        "cvss_vector",
        "cvss_v2_score",
        "cvss_v2_vector",
        "severity",
        "cwe_ids",
        "references",
        "vuln_status",
        "is_kev",
        "kev_date_added",
        "kev_due_date",
        "kev_required_action",
        "kev_ransomware_use",
        "raw_source",
    } <= columns
    ap_columns = set(Base.metadata.tables["cve_affected_products"].columns.keys())
    assert {
        "cpe_criteria",
        "version_start_including",
        "version_start_excluding",
        "version_end_including",
        "version_end_excluding",
        "version_range",
    } <= ap_columns


def test_asset_relationship_columns() -> None:
    columns = set(Base.metadata.tables["asset_relationships"].columns.keys())
    assert {"source_asset_id", "target_asset_id", "relation_type", "protocol", "port", "notes"} <= columns


def test_property_mapped_columns() -> None:
    assert "hostname" in inspect(Asset).columns
    assert "email" in inspect(User).columns
    assert "role" in inspect(Membership).columns
