"""SQLAlchemy models package.

All models are imported here so Alembic autogenerate sees complete metadata.
"""

from app.models.alert import Alert, SimulatorRun
from app.models.asset import Asset
from app.models.asset_change_history import AssetChangeHistory
from app.models.asset_relationship import AssetRelationship
from app.models.asset_software import AssetSoftware
from app.models.asset_vulnerability import AssetVulnerability, AssetVulnerabilityHistory
from app.models.audit_log import AuditLog
from app.models.base import Base
from app.models.comment import Comment
from app.models.cve import Cve
from app.models.cve_affected_product import CveAffectedProduct
from app.models.incident import Incident
from app.models.incident_asset import IncidentAsset, IncidentVulnerability
from app.models.incident_event import IncidentEvent
from app.models.lab import SimulationSession, WebsiteAnalysis
from app.models.membership import Membership
from app.models.mfa_recovery_code import MfaRecoveryCode
from app.models.organization import Organization
from app.models.refresh_token import RefreshToken
from app.models.score_snapshot import (
    ConfigFinding,
    GeneratedReport,
    SecurityScoreSnapshot,
)
from app.models.security_event import SecurityEvent
from app.models.sync_run import SyncRun
from app.models.threat_intel import (
    AbuseReport,
    IntelProviderCredential,
    ReportingDestinationOverride,
    WebsiteInvestigation,
)
from app.models.user import User

__all__ = [
    "Base",
    "Organization",
    "User",
    "Membership",
    "Asset",
    "AssetSoftware",
    "Cve",
    "CveAffectedProduct",
    "AssetVulnerability",
    "AssetVulnerabilityHistory",
    "Incident",
    "IncidentAsset",
    "IncidentVulnerability",
    "IncidentEvent",
    "Comment",
    "AuditLog",
    "SyncRun",
    "AssetRelationship",
    "AssetChangeHistory",
    "SecurityEvent",
    "Alert",
    "SimulatorRun",
    "SecurityScoreSnapshot",
    "ConfigFinding",
    "GeneratedReport",
    "RefreshToken",
    "MfaRecoveryCode",
    "SimulationSession",
    "WebsiteAnalysis",
    "WebsiteInvestigation",
    "AbuseReport",
    "IntelProviderCredential",
    "ReportingDestinationOverride",
]
