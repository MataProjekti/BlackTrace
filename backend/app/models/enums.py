from __future__ import annotations

from enum import StrEnum


class MembershipRole(StrEnum):
    owner = "owner"
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class AssetStatus(StrEnum):
    active = "active"
    degraded = "degraded"
    inactive = "inactive"
    maintenance = "maintenance"
    retired = "retired"


class AssetCriticality(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class VulnerabilityStatus(StrEnum):
    needs_review = "needs_review"
    new = "new"
    reviewed = "reviewed"
    accepted = "accepted"
    remediated = "remediated"


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class IncidentStatus(StrEnum):
    open = "open"
    investigating = "investigating"
    contained = "contained"
    resolved = "resolved"


class IncidentCategory(StrEnum):
    malware = "malware"
    phishing = "phishing"
    unauthorized_access = "unauthorized_access"
    data_exposure = "data_exposure"
    vulnerability_exploitation = "vulnerability_exploitation"
    dos = "dos"
    policy_violation = "policy_violation"
    other = "other"


class IncidentEventType(StrEnum):
    created = "created"
    status_changed = "status_changed"
    severity_changed = "severity_changed"
    assigned = "assigned"
    comment_added = "comment_added"
    asset_linked = "asset_linked"
    vulnerability_linked = "vulnerability_linked"
    note = "note"
    evidence_added = "evidence_added"


class AuditAction(StrEnum):
    create = "create"
    update = "update"
    delete = "delete"
    login = "login"
    logout = "logout"
    export = "export"


class SyncStatus(StrEnum):
    running = "running"
    success = "success"
    failed = "failed"


class RelationshipType(StrEnum):
    network = "network"
    dependency = "dependency"
    ownership = "ownership"
    observed = "observed"


class MatchConfidence(StrEnum):
    high = "high"
    medium = "medium"


class SimulatorRunStatus(StrEnum):
    running = "running"
    completed = "completed"
    stopped = "stopped"
    failed = "failed"


class AlertStatus(StrEnum):
    open = "open"
    acknowledged = "acknowledged"
    closed = "closed"


class EventType(StrEnum):
    login_failure_burst = "login_failure_burst"
    suspicious_process = "suspicious_process"
    port_scan_detected = "port_scan_detected"
    malware_signature = "malware_signature"
    privilege_escalation = "privilege_escalation"
    outbound_anomaly = "outbound_anomaly"
    config_change = "config_change"
    vuln_exploit_attempt = "vuln_exploit_attempt"
    service_down = "service_down"
