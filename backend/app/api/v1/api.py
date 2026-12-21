from fastapi import APIRouter

from app.api.v1.endpoints import health
from app.api.v1.endpoints.assets import findings_router
from app.api.v1.endpoints.assets import router as assets_router
from app.api.v1.endpoints.audit import router as audit_router
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.dashboard import router as dashboard_router
from app.api.v1.endpoints.incidents import router as incidents_router
from app.api.v1.endpoints.lab import router as lab_router
from app.api.v1.endpoints.members import router as members_router
from app.api.v1.endpoints.organizations import router as organizations_router
from app.api.v1.endpoints.reports import router as reports_router
from app.api.v1.endpoints.settings import router as settings_router
from app.api.v1.endpoints.simulator import router as simulator_router
from app.api.v1.endpoints.vulnerabilities import router as vulnerabilities_router
from app.api.v1.endpoints.website import router as website_router
from app.api.v1.endpoints.website_intel import router as website_intel_router
from app.api.v1.endpoints.ws import router as ws_router

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth_router)
api_router.include_router(organizations_router)
api_router.include_router(members_router)
api_router.include_router(vulnerabilities_router)
api_router.include_router(assets_router)
api_router.include_router(findings_router)
api_router.include_router(dashboard_router)
api_router.include_router(incidents_router)
api_router.include_router(simulator_router)
api_router.include_router(lab_router)
api_router.include_router(website_router)
api_router.include_router(website_intel_router)
api_router.include_router(reports_router)
api_router.include_router(audit_router)
api_router.include_router(settings_router)
api_router.include_router(ws_router)
