"""Website Threat Intelligence & Abuse Reporting Center service.

All investigations are real passive observations and evidence-based assessments.
No exploitation, form submission or automatic abuse-report submission happens.
"""

from __future__ import annotations

import asyncio
import base64
import io
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

from fastapi import HTTPException, status
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.secret_box import decrypt_value, encrypt_value
from app.integrations.threat_intel import providers as intel
from app.integrations.threat_intel.classifier import assess_website
from app.integrations.threat_intel.destinations import (
    ABUSE_TYPES,
    DESTINATION_BY_KEY,
    DESTINATIONS,
    recommend_destinations,
)
from app.integrations.threat_intel.fetch import extract_content, safe_fetch
from app.models.threat_intel import (
    AbuseReport,
    IntelProviderCredential,
    ReportingDestinationOverride,
    WebsiteInvestigation,
)
from app.services.authz import Principal, authorize
from app.services.website_service import (
    _tls_probe,
    analyze_profile,
    assert_public_target,
    parse_target,
)

MAX_ATTACHMENT_CHARS = 450_000
MAX_ATTACHMENTS = 4
MAX_EXTRA_EVIDENCE = 20
ALLOWED_ATTACHMENT_PREFIXES = ("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,")


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def investigation_summary(row: WebsiteInvestigation) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "url": row.url,
        "final_url": row.final_url,
        "hostname": row.hostname,
        "status": row.status,
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "confidence": row.confidence,
        "top_category": row.top_category,
        "top_category_label": row.top_category_label,
        "category": row.top_category,
        "category_label": row.top_category_label,
        "external_intel_consent": bool(row.external_intel_consent),
        "is_simulated": bool(row.is_simulated),
        "source": row.source,
        "created_at": _iso(row.created_at),
        "completed_at": _iso(row.completed_at),
    }


def investigation_detail(row: WebsiteInvestigation) -> dict[str, Any]:
    data = investigation_summary(row)
    data["result"] = row.result or {}
    data["created_by"] = str(row.created_by) if row.created_by else None
    return data


def _report_summary(row: AbuseReport) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "investigation_id": str(row.investigation_id),
        "abuse_type": row.abuse_type,
        "abuse_label": row.abuse_label,
        "status": row.status,
        "destination_key": row.destination_key,
        "destination_name": row.destination_name,
        "destination_url": row.destination_url,
        "title": row.title,
        "description": row.description,
        "comments": row.comments,
        "evidence_count": len(row.evidence or []),
        "attachments_count": len(row.attachments or []),
        "is_simulated": bool(row.is_simulated),
        "source": row.source,
        "prepared_at": _iso(row.prepared_at),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def report_detail(row: AbuseReport) -> dict[str, Any]:
    data = _report_summary(row)
    data["evidence"] = row.evidence or []
    data["attachments"] = row.attachments or []
    data["report"] = row.report or {}
    return data


def _clear_message(exc: Exception) -> str:
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    return f"{type(exc).__name__}: {str(exc)[:160]}"


class WebsiteIntelService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # ------------------------------------------------------------------ helpers

    async def _provider_credentials(self, organization_id: uuid.UUID) -> tuple[dict[str, dict[str, Any]], dict[str, str | None]]:
        rows = list(
            (
                await self.session.execute(
                    select(IntelProviderCredential).where(IntelProviderCredential.organization_id == organization_id)
                )
            )
            .scalars()
            .all()
        )
        settings = get_settings()
        meta: dict[str, dict[str, Any]] = {}
        keys: dict[str, str | None] = {}
        for provider in intel.PROVIDERS:
            key = provider["key"]
            row = next((r for r in rows if r.provider == key), None)
            env_key = str(getattr(settings, provider["env_attr"], "") or "").strip() or None
            org_key: str | None = None
            if row is not None and row.api_key_encrypted:
                try:
                    org_key = decrypt_value(row.api_key_encrypted).strip() or None
                except Exception:  # noqa: BLE001
                    org_key = None
            enabled = bool(row.enabled) if row is not None else True
            if row is not None and row.api_key_encrypted and org_key is None:
                enabled = False
            keys[key] = (org_key or env_key) if enabled else None
            if not enabled:
                keys[key] = None
            source = "organization" if org_key else ("environment" if env_key else None)
            meta[key] = {
                **provider,
                "enabled": enabled,
                "has_key": bool(org_key or env_key),
                "key_source": source,
                "updated_at": _iso(row.updated_at) if row is not None else None,
            }
        return meta, keys

    async def _get_investigation(self, principal: Principal, investigation_id: str) -> WebsiteInvestigation:
        try:
            target_id = uuid.UUID(str(investigation_id))
        except ValueError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found") from None
        row = (
            await self.session.execute(
                select(WebsiteInvestigation).where(
                    WebsiteInvestigation.organization_id == principal.organization_id,
                    WebsiteInvestigation.id == target_id,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
        return row

    async def _get_report(self, principal: Principal, report_id: str) -> AbuseReport:
        try:
            target_id = uuid.UUID(str(report_id))
        except ValueError:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found") from None
        row = (
            await self.session.execute(
                select(AbuseReport).where(
                    AbuseReport.organization_id == principal.organization_id,
                    AbuseReport.id == target_id,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
        return row

    # ------------------------------------------------------------------ investigation

    async def investigate(
        self,
        principal: Principal,
        *,
        url: str,
        external_intel_consent: bool = False,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "website_intel:write")
        target = parse_target(url)
        assert_public_target(target.hostname, target.port)
        started = datetime.now(UTC)
        stages: list[dict[str, Any]] = []

        def stage(key: str, label: str, stage_status: str, detail: str) -> None:
            stages.append({"key": key, "label": label, "status": stage_status, "detail": detail})
            _ = key, label, stage_status, detail

        stage("validate", "URL validation and SSRF guard", "completed", f"{target.normalized} resolved to public address(es) only.")

        # 1) Safe passive HTTP fetch + TLS probe + HTML extraction.
        http_error: str | None = None
        try:
            fetched = await safe_fetch(target)
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001
            fetched = {
                "status_code": None, "final_url": target.normalized, "headers": {}, "cookies": [],
                "html": "", "redirect_chain": [], "error": _clear_message(exc), "hostname": target.hostname,
            }
        final_url = str(fetched["final_url"])
        final_parts = urlsplit(final_url)
        final_hostname = (final_parts.hostname or target.hostname).lower()
        http_error = fetched.get("error")
        redirect_chain = fetched.get("redirect_chain") or []
        if fetched.get("status_code") is not None:
            stage("fetch", "Safe HTTP GET and redirect analysis", "completed", f"HTTP {fetched['status_code']} in {len(redirect_chain)} redirect hop(s). No forms submitted, no files executed.")
        else:
            stage("fetch", "Safe HTTP GET and redirect analysis", "unavailable", http_error or "Target did not respond to a passive GET.")

        # 2) TLS probe.
        if final_parts.scheme == "https":
            tls = await asyncio.to_thread(_tls_probe, final_parts.hostname or target.hostname, final_parts.port or 443)
        else:
            tls = {"available": False, "error": "Site is not served over HTTPS", "version": None}
        stage("tls", "TLS certificate probe", "completed" if tls.get("available") else "unavailable", f"TLS {tls.get('version')}" if tls.get("available") else str(tls.get("error") or "Not available"))

        profile_http = analyze_profile(
            url=target.normalized,
            final_url=final_url,
            status_code=fetched.get("status_code"),
            headers=fetched.get("headers") or {},
            cookies=fetched.get("cookies") or [],
            html=fetched.get("html") or "",
            tls=tls,
            error=http_error,
            scope="Passive public observation: one bounded HTTP GET per hop, DNS/RDAP/TLS metadata and optional external threat-intelligence lookups. No exploitation, no form submissions, no file downloads.",
        )
        content = extract_content(fetched.get("html") or "", final_url, final_hostname)
        stage("extract", "Technology and content indicator extraction", "completed" if content.get("length") else "skipped", f"{len(content.get('scripts', []))} script(s), {len(content.get('forms', []))} form(s), {len(content.get('download_links', []))} download link(s) observed." if content.get("length") else "No HTML content was available to parse.")

        # 3) External lookups (only with explicit consent).
        hostname = target.hostname
        domain: dict[str, Any] = {"availability": "skipped_no_consent", "error": "External lookups were not permitted by the user."}
        dns: dict[str, Any] = {"availability": "skipped_no_consent", "a": [], "aaaa": [], "mx": [], "ns": [], "txt": [], "cname": [], "caa": [], "total_records": 0}
        hosting: list[dict[str, Any]] = []
        ct: dict[str, Any] = {"availability": "skipped_no_consent"}
        provider_results: list[dict[str, Any]] = []
        if external_intel_consent:
            meta, keys = await self._provider_credentials(principal.organization_id)
            dns = await intel.dns_lookup(hostname)
            stage("dns", "DNS records (DNS-over-HTTPS)", "completed" if dns.get("availability") == "available" else "unavailable", f"{dns.get('total_records', 0)} record(s) via {dns.get('resolver', 'unknown resolver')}.")
            domain = await intel.rdap_lookup(hostname)
            stage("rdap", "RDAP domain registration", "completed" if domain.get("availability") == "available" else "unavailable", f"Registrar: {domain.get('registrar') or 'unknown'}; age: {domain.get('age_days') if domain.get('age_days') is not None else 'unknown'} day(s)." if domain.get("availability") == "available" else str(domain.get("error") or "Not available"))
            ct = await intel.ct_lookup(hostname)
            stage("ct", "Certificate transparency logs", "completed" if ct.get("availability") == "available" else "unavailable", f"{ct.get('certificate_count', 0)} certificate log entr(ies)." if ct.get("availability") == "available" else str(ct.get("error") or "Not available"))

            ip_candidates: list[str] = list(dns.get("a") or [])[:2] + list(dns.get("aaaa") or [])[:1]
            if ip_candidates:
                geo_results = await asyncio.gather(*[intel.ip_info(ip) for ip in ip_candidates], return_exceptions=True)
                for ip, geo in zip(ip_candidates, geo_results, strict=False):
                    if isinstance(geo, Exception):
                        hosting.append({"ip": ip, "availability": "unavailable", "error": _clear_message(geo)})
                    else:
                        hosting.append(geo)
            stage("hosting", "IP address, ASN and hosting geolocation", "completed" if any(h.get("availability") == "available" for h in hosting) else ("unavailable" if hosting else "skipped"), "; ".join(f"{h.get('ip')} {h.get('asn') or h.get('error') or 'unknown'}" for h in hosting[:2]) or "No public IP address was resolved.")

            ipv4 = next((h.get("ip") for h in hosting if h.get("ip")), None)
            provider_keys = [
                ("safe_browsing", intel.gsb_lookup(final_url, keys.get("safe_browsing"))),
                ("virustotal", intel.vt_lookup(final_url, keys.get("virustotal"))),
                ("urlhaus", intel.urlhaus_lookup(hostname, keys.get("urlhaus"))),
                ("phishtank", intel.phishtank_lookup(final_url, keys.get("phishtank"))),
                ("alienvault_otx", intel.otx_lookup(hostname, keys.get("alienvault_otx"))),
            ]
            if ipv4:
                provider_keys.append(("abuseipdb", intel.abuseipdb_lookup(ipv4, keys.get("abuseipdb"))))
            else:
                provider_keys.append(("abuseipdb", asyncio.sleep(0, result={"provider": "abuseipdb", "status": "skipped_no_ip", "summary": "No resolved IPv4 address was available for AbuseIPDB lookup.", "indicators": [], "references": [], "raw": {}, "fetched_at": intel.now_iso()})))
            raw_results = await asyncio.gather(*[task for _, task in provider_keys], return_exceptions=True)
            for (provider_key, _), outcome in zip(provider_keys, raw_results, strict=False):
                if isinstance(outcome, Exception):
                    outcome = {"provider": provider_key, "status": "unavailable", "summary": _clear_message(outcome), "indicators": [], "references": [], "raw": {}, "fetched_at": intel.now_iso()}
                if not meta.get(provider_key, {}).get("enabled", True):
                    outcome = {**outcome, "status": "disabled", "summary": "Provider disabled by organization administrator."}
                provider_results.append(outcome)
            contributing = [r["provider"] for r in provider_results if r.get("status") in {"ok", "no_match", "clean"}]
            stage("providers", "External threat intelligence providers", "completed" if contributing else "unavailable", f"Responded: {', '.join(contributing)}" if contributing else "No external provider returned usable data. See provider statuses for details.")
        else:
            stage("dns", "DNS records (DNS-over-HTTPS)", "skipped", "Skipped: external lookup consent was not given.")
            stage("rdap", "RDAP domain registration", "skipped", "Skipped: external lookup consent was not given.")
            stage("ct", "Certificate transparency logs", "skipped", "Skipped: external lookup consent was not given.")
            stage("hosting", "IP address, ASN and hosting geolocation", "skipped", "Skipped: external lookup consent was not given.")
            for provider in intel.PROVIDERS:
                provider_results.append({
                    "provider": provider["key"], "status": "skipped_no_consent",
                    "summary": "Skipped: the user did not consent to sharing this public URL or hostname with external providers.",
                    "indicators": [], "references": [], "raw": {}, "fetched_at": intel.now_iso(),
                })
            stage("providers", "External threat intelligence providers", "skipped", "Skipped: external lookup consent was not given.")

        # 4) Evidence-based classification.
        profile = {
            "hostname": hostname,
            "scheme": target.scheme,
            "http": {
                "status_code": fetched.get("status_code"),
                "final_url": final_url,
                "redirect_chain": redirect_chain,
                "security_headers": profile_http.get("security_headers", []),
                "technologies": profile_http.get("technologies", []),
                "headers": fetched.get("headers") or {},
                "error": http_error,
            },
            "tls": tls,
            "domain": domain,
            "dns": dns,
            "hosting": hosting,
            "content": content,
        }
        assessment = assess_website(profile, provider_results)
        overall = assessment["overall"]
        stage("classify", "Threat classification", "completed", f"{overall['risk_level'].upper()} risk ({overall['risk_score']}/100, confidence {overall['confidence']}%). {overall['top_category_label']}.")

        observations = self._observations(domain, dns, hosting, tls, fetched, ct)
        abuse_type = (overall.get("abuse_types") or [None])[0]
        registrar_abuse = domain.get("registrar_abuse") if isinstance(domain, dict) else None
        recommended = self._available_destinations_rows(await self._destination_rows(principal.organization_id))
        reporting = {
            "recommended_abuse_type": abuse_type,
            "recommended_abuse_label": ABUSE_TYPES.get(abuse_type or "", "No abuse type determined"),
            "recommended_destinations": [item for item in recommend_destinations(abuse_type, registrar_abuse=registrar_abuse) if item["key"] in {d["key"] for d in recommended if d["enabled"]}],
            "all_destinations": recommended,
            "note": "BLACKTRACE never submits reports automatically. Open the official destination and submit after your own review.",
        }
        stage("report", "Report preparation options", "completed", "Recommended reporting destinations were selected from the detected abuse type." if abuse_type else "No abuse indicators were detected, so no automatic abuse type was assigned.")

        result: dict[str, Any] = {
            "url": target.normalized,
            "final_url": final_url,
            "hostname": hostname,
            "final_hostname": final_hostname,
            "scheme": target.scheme,
            "investigated_at": started.isoformat(),
            "completed_at": datetime.now(UTC).isoformat(),
            "is_simulated": False,
            "source": "website_intel",
            "external_intel_consent": external_intel_consent,
            "scope": profile_http.get("scope"),
            "overall": overall,
            "technical": {
                "domain": domain,
                "dns": dns,
                "hosting": hosting,
                "tls": tls,
                "http": {
                    "status_code": fetched.get("status_code"),
                    "final_url": final_url,
                    "https": target.scheme == "https",
                    "redirect_chain": redirect_chain,
                    "security_headers": profile_http.get("security_headers", []),
                    "technologies": profile_http.get("technologies", []),
                    "headers": fetched.get("headers") or {},
                    "cookies_count": len(fetched.get("cookies") or []),
                    "http_security_findings": profile_http.get("findings", []),
                    "http_security_score": profile_http.get("risk_score"),
                    "http_security_level": profile_http.get("risk_level"),
                    "error": http_error,
                },
                "certificate_transparency": ct,
                "content": content,
            },
            "intelligence": {
                "providers": provider_results,
                "contributed_sources": [r["provider"] for r in provider_results if r.get("indicators")],
                "responded_sources": [r["provider"] for r in provider_results if r.get("status") in {"ok", "no_match", "clean"}],
                "consent": external_intel_consent,
            },
            "classifications": assessment["classifications"],
            "evidence": assessment["evidence"],
            "observations": observations,
            "reporting": reporting,
            "stages": stages,
        }

        row = WebsiteInvestigation(
            organization_id=principal.organization_id,
            created_by=principal.user_id,
            url=target.normalized,
            final_url=final_url,
            hostname=hostname,
            status="completed",
            risk_score=int(overall["risk_score"]),
            risk_level=str(overall["risk_level"]),
            confidence=int(overall["confidence"]),
            top_category=overall.get("top_category"),
            top_category_label=overall.get("top_category_label"),
            external_intel_consent=external_intel_consent,
            result=result,
            is_simulated=False,
            source="website_intel",
            completed_at=datetime.now(UTC),
        )
        self.session.add(row)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="website_investigated",
            resource_type="website_investigation",
            resource_id=row.id,
            changes={"hostname": row.hostname, "risk_level": row.risk_level, "risk_score": row.risk_score, "external_intel_consent": external_intel_consent},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(row)
        return investigation_detail(row)

    @staticmethod
    def _observations(domain: dict[str, Any], dns: dict[str, Any], hosting: list[dict[str, Any]], tls: dict[str, Any], fetched: dict[str, Any], ct: dict[str, Any]) -> list[dict[str, Any]]:
        now = datetime.now(UTC).isoformat()
        items: list[dict[str, Any]] = []

        def add(title: str, detail: str, source: str, source_url: str = "", technical: str = "") -> None:
            items.append({"title": title, "detail": detail, "source": source, "source_url": source_url, "observed_at": now, "technical": technical})

        if domain.get("availability") == "available":
            add("RDAP domain registration", f"Registrar: {domain.get('registrar') or 'unknown'}; created: {domain.get('created_at') or 'unknown'}; expires: {domain.get('expires_at') or 'unknown'}; age: {domain.get('age_days') if domain.get('age_days') is not None else 'unknown'} day(s); statuses: {', '.join(domain.get('statuses') or []) or 'none'}.", "RDAP", domain.get("source") or "", domain.get("domain") or "")
        if dns.get("availability") == "available":
            add("DNS records", f"A: {', '.join(dns.get('a') or []) or 'none'} | AAAA: {', '.join(dns.get('aaaa') or []) or 'none'} | NS: {', '.join((dns.get('ns') or [])[:5]) or 'none'} | MX: {', '.join((dns.get('mx') or [])[:5]) or 'none'}.", dns.get("resolver") or "DNS", "", "")
        for host in hosting:
            if host.get("availability") == "available":
                add("Hosting information", f"IP {host.get('ip')}: ASN {host.get('asn') or 'unknown'}, organization {host.get('org') or 'unknown'}, country {host.get('country') or 'unknown'}, city {host.get('city') or 'unknown'}. This is the estimated hosting location, not the physical location of the operator.", "ipinfo.io", host.get("source") or "", str(host.get("ip") or ""))
        if tls.get("available"):
            add("TLS certificate", f"TLS {tls.get('version')}; issuer {tls.get('issuer')}; subject {tls.get('subject')}; expires {tls.get('expires_at') or 'unknown'} ({tls.get('days_until_expiry') if tls.get('days_until_expiry') is not None else 'unknown'} day(s)).", "TLS probe", "", "certificate")
        if fetched.get("status_code"):
            chain = " -> ".join([str(fetched.get("final_url"))] + [str(h.get("to")) for h in fetched.get("redirect_chain") or []])
            add("HTTP observation", f"HTTP {fetched.get('status_code')}; redirect chain: {chain or fetched.get('final_url')}; server header: {(fetched.get('headers') or {}).get('server', 'unknown')}.", "Passive HTTP GET", fetched.get("final_url") or "", f"status {fetched.get('status_code')}")
        if ct.get("availability") == "available":
            add("Certificate transparency", f"{ct.get('certificate_count', 0)} certificate log entries; {ct.get('unique_names', 0)} unique names; earliest notBefore: {ct.get('earliest_not_before') or 'unknown'}.", "crt.sh", ct.get("source") or "", "")
        if not items:
            add("Technical observations unavailable", "No external or HTTP observations were collected. Enable external lookup consent or verify that the website is reachable.", "BLACKTRACE")
        return items

    # ------------------------------------------------------------------ history / map / compare

    async def list_investigations(
        self,
        principal: Principal,
        *,
        search: str | None = None,
        category: str | None = None,
        risk_level: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        conditions = [WebsiteInvestigation.organization_id == principal.organization_id]
        if search:
            needle = f"%{search.strip().lower()}%"
            conditions.append(or_(func.lower(WebsiteInvestigation.hostname).like(needle), func.lower(WebsiteInvestigation.url).like(needle)))
        if category and category != "all":
            conditions.append(WebsiteInvestigation.top_category == category)
        if risk_level and risk_level != "all":
            conditions.append(WebsiteInvestigation.risk_level == risk_level.lower())
        total = int((await self.session.execute(select(func.count()).select_from(WebsiteInvestigation).where(*conditions))).scalar_one() or 0)
        rows = list(
            (
                await self.session.execute(
                    select(WebsiteInvestigation).where(*conditions).order_by(WebsiteInvestigation.created_at.desc()).offset(offset).limit(limit)
                )
            )
            .scalars()
            .all()
        )
        return {
            "items": [investigation_summary(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
            "stats": await self._history_stats(principal.organization_id),
        }

    async def _history_stats(self, organization_id: uuid.UUID) -> dict[str, Any]:
        rows = list(
            (
                await self.session.execute(
                    select(WebsiteInvestigation).where(WebsiteInvestigation.organization_id == organization_id)
                )
            )
            .scalars()
            .all()
        )
        by_risk: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for row in rows:
            by_risk[row.risk_level] = by_risk.get(row.risk_level, 0) + 1
            if row.top_category:
                by_category[row.top_category] = by_category.get(row.top_category, 0) + 1
        return {"total": len(rows), "by_risk": by_risk, "by_category": by_category}

    async def get_investigation(self, principal: Principal, investigation_id: str) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        row = await self._get_investigation(principal, investigation_id)
        return investigation_detail(row)

    async def delete_investigation(self, principal: Principal, investigation_id: str, *, request: Any = None) -> None:
        authorize(principal, "website_intel:write")
        row = await self._get_investigation(principal, investigation_id)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="website_investigation_deleted",
            resource_type="website_investigation",
            resource_id=row.id,
            changes={"hostname": row.hostname},
            request=request,
        )
        # Explicit cleanup keeps behavior identical on databases without FK cascade enforcement.
        await delete_all_reports_for_investigation(self.session, principal.organization_id, row.id)
        await self.session.delete(row)
        await self.session.commit()

    async def compare(self, principal: Principal, ids: list[str]) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        if len(ids) < 2 or len(ids) > 4:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Select 2 to 4 investigations to compare")
        parsed: list[uuid.UUID] = []
        for raw in ids:
            try:
                parsed.append(uuid.UUID(str(raw)))
            except ValueError:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid investigation id") from None
        rows = list(
            (
                await self.session.execute(
                    select(WebsiteInvestigation).where(
                        WebsiteInvestigation.organization_id == principal.organization_id,
                        WebsiteInvestigation.id.in_(parsed),
                    )
                )
            )
            .scalars()
            .all()
        )
        if len(rows) != len(parsed):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="One or more investigations were not found")
        ordered = sorted(rows, key=lambda r: parsed.index(r.id))
        sessions = []
        for row in ordered:
            result = row.result or {}
            classifications = result.get("classifications") or []
            positive = [c for c in classifications if c.get("score", 0) > 0]
            sessions.append({
                **investigation_summary(row),
                "top_categories": [{"key": c["key"], "label": c["label"], "risk_level": c["risk_level"], "score": c["score"], "status": c["status"]} for c in sorted(positive, key=lambda c: c.get("score", 0), reverse=True)[:4]],
                "providers_contributed": (result.get("intelligence") or {}).get("contributed_sources") or [],
                "evidence_count": len(result.get("evidence") or []),
                "external_intel_consent": bool(row.external_intel_consent),
            })
        scores = [r.risk_score for r in ordered]
        return {
            "items": sessions,
            "count": len(sessions),
            "max_risk_score": max(scores) if scores else 0,
            "min_risk_score": min(scores) if scores else 0,
            "average_risk_score": round(sum(scores) / len(scores), 1) if scores else 0,
            "is_simulated": False,
            "note": "Comparison of real passive investigations. Scores reflect evidence-based indicators, not legal findings.",
        }

    async def map_data(self, principal: Principal, *, category: str | None = None, risk_level: str | None = None) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        conditions = [WebsiteInvestigation.organization_id == principal.organization_id]
        if category and category != "all":
            conditions.append(WebsiteInvestigation.top_category == category)
        if risk_level and risk_level != "all":
            conditions.append(WebsiteInvestigation.risk_level == risk_level.lower())
        rows = list(
            (
                await self.session.execute(
                    select(WebsiteInvestigation).where(*conditions).order_by(WebsiteInvestigation.created_at.desc()).limit(500)
                )
            )
            .scalars()
            .all()
        )
        points: list[dict[str, Any]] = []
        by_category: dict[str, int] = {}
        by_country: dict[str, int] = {}
        by_risk: dict[str, int] = {}
        missing_geo = 0
        for row in rows:
            result = row.result or {}
            by_risk[row.risk_level] = by_risk.get(row.risk_level, 0) + 1
            if row.top_category:
                by_category[row.top_category] = by_category.get(row.top_category, 0) + 1
            hosting = [h for h in (result.get("technical") or {}).get("hosting") or [] if h.get("availability") == "available"]
            primary = hosting[0] if hosting else None
            if primary and isinstance(primary.get("lat"), (int, float)) and isinstance(primary.get("lon"), (int, float)):
                country = primary.get("country") or "unknown"
                by_country[country] = by_country.get(country, 0) + 1
                points.append({
                    "id": str(row.id),
                    "hostname": row.hostname,
                    "url": row.url,
                    "risk_level": row.risk_level,
                    "risk_score": row.risk_score,
                    "confidence": row.confidence,
                    "top_category": row.top_category,
                    "top_category_label": row.top_category_label,
                    "created_at": _iso(row.created_at),
                    "lat": float(primary["lat"]),
                    "lon": float(primary["lon"]),
                    "country": country,
                    "city": primary.get("city"),
                    "asn": primary.get("asn"),
                    "org": primary.get("org"),
                    "hosting_ip": primary.get("ip"),
                })
            else:
                missing_geo += 1
        return {
            "points": points,
            "total_investigations": len(rows),
            "points_without_geolocation": missing_geo,
            "by_category": by_category,
            "by_country": by_country,
            "by_risk": by_risk,
            "is_simulated": False,
            "note": "Map points show the approximate hosting geolocation of the investigated domain's IP address. This is not the physical location of the website operator. No geolocation is invented: sites without reliable hosting geolocation are counted separately.",
        }

    # ------------------------------------------------------------------ provider settings

    async def get_providers(self, principal: Principal) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        meta, _ = await self._provider_credentials(principal.organization_id)
        return {
            "providers": list(meta.values()),
            "key_storage": "API keys are encrypted at rest (AES-GCM) and never returned to the browser.",
            "note": "Keys can be set per organization here, or via backend environment variables. External providers are only queried with explicit user consent per investigation.",
        }

    async def update_provider(self, principal: Principal, provider: str, payload: dict[str, Any], *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "website_intel:admin")
        if provider not in intel.PROVIDER_BY_KEY:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown provider")
        row = (
            await self.session.execute(
                select(IntelProviderCredential).where(
                    IntelProviderCredential.organization_id == principal.organization_id,
                    IntelProviderCredential.provider == provider,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            row = IntelProviderCredential(organization_id=principal.organization_id, provider=provider, enabled=True)
            self.session.add(row)
        changed: dict[str, Any] = {}
        if "enabled" in payload and payload["enabled"] is not None:
            row.enabled = bool(payload["enabled"])
            changed["enabled"] = row.enabled
        raw_key = payload.get("api_key")
        if payload.get("clear_key"):
            row.api_key_encrypted = None
            changed["api_key"] = "cleared"
        elif isinstance(raw_key, str) and raw_key.strip():
            key = raw_key.strip()
            if len(key) > 512 or any(ch.isspace() for ch in key):
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="API key must be a single token without spaces (max 512 characters)")
            row.api_key_encrypted = encrypt_value(key)
            changed["api_key"] = "updated"
        row.updated_by = principal.user_id
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="intel_provider_updated",
            resource_type="intel_provider",
            resource_id=row.id,
            changes={"provider": provider, **changed},
            request=request,
        )
        await self.session.commit()
        return await self.get_providers(principal)

    # ------------------------------------------------------------------ destinations

    async def _destination_rows(self, organization_id: uuid.UUID) -> list[dict[str, Any]]:
        overrides = list(
            (
                await self.session.execute(
                    select(ReportingDestinationOverride).where(ReportingDestinationOverride.organization_id == organization_id)
                )
            )
            .scalars()
            .all()
        )
        override_by_key = {o.destination_key: o for o in overrides}
        items: list[dict[str, Any]] = []
        for dest in DESTINATIONS:
            override = override_by_key.get(dest["key"])
            enabled = override.enabled if override is not None else True
            url = override.url if override is not None and override.url else dest["url"]
            items.append({
                **dest,
                "url": url,
                "enabled": enabled,
                "is_overridden": bool(override is not None and (override.url or not override.enabled or override.note)),
                "note_override": override.note if override is not None else None,
                "updated_at": _iso(override.updated_at) if override is not None else None,
            })
        return items

    @staticmethod
    def _available_destinations_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return rows

    async def get_destinations(self, principal: Principal) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        rows = await self._destination_rows(principal.organization_id)
        return {
            "destinations": rows,
            "abuse_types": ABUSE_TYPES,
            "note": "Official reporting links are maintained in the backend registry and can be overridden per organization by administrators. BLACKTRACE never invents contact details and never submits reports automatically.",
        }

    async def update_destination(self, principal: Principal, key: str, payload: dict[str, Any], *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "website_intel:admin")
        if key not in DESTINATION_BY_KEY:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown reporting destination")
        row = (
            await self.session.execute(
                select(ReportingDestinationOverride).where(
                    ReportingDestinationOverride.organization_id == principal.organization_id,
                    ReportingDestinationOverride.destination_key == key,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            row = ReportingDestinationOverride(organization_id=principal.organization_id, destination_key=key, enabled=True)
            self.session.add(row)
        if "url" in payload:
            url = payload.get("url")
            if url is None or str(url).strip() == "":
                row.url = None
            else:
                clean = str(url).strip()
                if len(clean) > 1024:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Destination URL is too long")
                parts = urlsplit(clean)
                if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Destination URL must be a valid https:// URL without credentials")
                row.url = clean
        if "enabled" in payload and payload["enabled"] is not None:
            row.enabled = bool(payload["enabled"])
        if "note" in payload:
            note = payload.get("note")
            row.note = (str(note).strip()[:500] if note else None) or None
        row.updated_by = principal.user_id
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="reporting_destination_updated",
            resource_type="reporting_destination",
            resource_id=row.id,
            changes={"destination": key, "url": row.url, "enabled": row.enabled},
            request=request,
        )
        await self.session.commit()
        return await self.get_destinations(principal)

    # ------------------------------------------------------------------ abuse reports

    async def prepare_report(
        self,
        principal: Principal,
        *,
        investigation_id: str,
        abuse_type: str | None = None,
        destination_key: str | None = None,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "website_intel:write")
        inv = await self._get_investigation(principal, investigation_id)
        result = inv.result or {}
        overall = result.get("overall") or {}
        allowed_types = overall.get("abuse_types") or []
        chosen_type = abuse_type or (allowed_types[0] if allowed_types else None)
        if not chosen_type:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No abuse indicators were detected, so BLACKTRACE cannot assign a report type automatically. Investigate further or add evidence manually.")
        if chosen_type not in ABUSE_TYPES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unsupported abuse type")
        domain = (result.get("technical") or {}).get("domain") or {}
        registrar_abuse = domain.get("registrar_abuse") if isinstance(domain, dict) else None
        all_dest = await self._destination_rows(principal.organization_id)
        enabled_keys = {d["key"] for d in all_dest if d["enabled"]}
        recommended = [d for d in recommend_destinations(chosen_type, registrar_abuse=registrar_abuse) if d["key"] in enabled_keys]
        if destination_key:
            destination = next((d for d in recommended if d["key"] == destination_key), None)
            if destination is None:
                destination = next((d for d in all_dest if d["key"] == destination_key and d["enabled"]), None)
            if destination is None:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Selected reporting destination is not available for this abuse type")
        else:
            destination = recommended[0] if recommended else (all_dest[0] if all_dest else None)
        if destination is None:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No reporting destination is enabled for this organization")
        technical = result.get("technical") or {}
        providers = (result.get("intelligence") or {}).get("providers") or []
        provider_refs = [r for r in providers if r.get("status") in {"ok", "no_match", "clean"}]
        evidence = [dict(e) for e in (result.get("evidence") or [])]
        for obs in result.get("observations") or []:
            if obs.get("title") in {"RDAP domain registration", "DNS records", "Hosting information", "TLS certificate", "HTTP observation"}:
                evidence.append({
                    "category": "technical",
                    "title": obs.get("title"),
                    "detail": obs.get("detail"),
                    "strength": "observation",
                    "source": obs.get("source"),
                    "source_url": obs.get("source_url"),
                    "observed_at": obs.get("observed_at"),
                    "kind": "technical",
                })
        findings = self._technical_findings(result)
        external_summary = [{"provider": r["provider"], "status": r.get("status"), "summary": r.get("summary")} for r in provider_refs]
        positive = [c for c in (result.get("classifications") or []) if c.get("score", 0) > 0]
        top_label = overall.get("top_category_label") or (positive[0]["label"] if positive else "Suspected abuse")
        investigation_date = _iso(inv.completed_at or inv.created_at) or datetime.now(UTC).isoformat()
        description = self._report_description(
            inv=inv,
            abuse_type=chosen_type,
            abuse_label=ABUSE_TYPES[chosen_type],
            result=result,
            destination=destination,
        )
        title = f"Abuse report - {ABUSE_TYPES[chosen_type]} - {inv.hostname}"
        snapshot = {
            "website_url": inv.url,
            "final_url": inv.final_url,
            "domain": inv.hostname,
            "investigation_date": investigation_date,
            "investigation_id": str(inv.id),
            "abuse_type": chosen_type,
            "abuse_label": ABUSE_TYPES[chosen_type],
            "risk_classification": {
                "risk_level": overall.get("risk_level"),
                "risk_score": overall.get("risk_score"),
                "confidence": overall.get("confidence"),
                "status": overall.get("status"),
                "top_category": overall.get("top_category"),
                "top_category_label": top_label,
            },
            "technical_findings": findings,
            "external_intelligence": external_summary,
            "evidence_references": [{"id": e.get("id"), "title": e.get("title"), "source": e.get("source"), "source_url": e.get("source_url"), "strength": e.get("strength"), "observed_at": e.get("observed_at")} for e in evidence],
            "destination": {"key": destination["key"], "name": destination["name"], "url": destination.get("url"), "region": destination.get("region")},
            "explanation_of_suspected_violation": description,
            "disclaimer": "This report was generated from a passive, automated investigation and user-reviewed indicators. It is not a legal finding or accusation. BLACKTRACE does not submit reports automatically; the user must review and submit it through the official destination.",
        }
        row = AbuseReport(
            organization_id=principal.organization_id,
            investigation_id=inv.id,
            created_by=principal.user_id,
            abuse_type=chosen_type,
            abuse_label=ABUSE_TYPES[chosen_type],
            status="prepared",
            destination_key=destination["key"],
            destination_name=destination["name"],
            destination_url=destination.get("url"),
            title=title,
            description=description,
            comments="",
            evidence=evidence,
            attachments=[],
            report=snapshot,
            is_simulated=False,
            source="website_intel",
            prepared_at=datetime.now(UTC),
        )
        self.session.add(row)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="abuse_report_prepared",
            resource_type="abuse_report",
            resource_id=row.id,
            changes={"investigation_id": str(inv.id), "abuse_type": chosen_type, "destination": destination["key"]},
            request=request,
        )
        await self.session.commit()
        await self.session.refresh(row)
        return report_detail(row)

    def _technical_findings(self, result: dict[str, Any]) -> list[str]:
        technical = result.get("technical") or {}
        domain = technical.get("domain") or {}
        dns = technical.get("dns") or {}
        tls = technical.get("tls") or {}
        http = technical.get("http") or {}
        hosting = technical.get("hosting") or []
        findings: list[str] = []
        findings.append(f"Target URL: {result.get('url')} (final URL: {result.get('final_url')})")
        if domain.get("availability") == "available":
            findings.append(f"Domain {domain.get('domain') or result.get('hostname')}: registrar {domain.get('registrar') or 'unknown'}, created {domain.get('created_at') or 'unknown'}, age {domain.get('age_days') if domain.get('age_days') is not None else 'unknown'} day(s).")
        else:
            findings.append(f"RDAP registration data: {domain.get('error') or 'not available'}.")
        a_records = dns.get("a") or []
        findings.append(f"DNS A records: {', '.join(a_records[:5]) or 'not available'}; NS records: {', '.join((dns.get('ns') or [])[:5]) or 'not available'}.")
        for host in hosting[:2]:
            if host.get("availability") == "available":
                findings.append(f"Hosting: IP {host.get('ip')}, ASN {host.get('asn') or 'unknown'}, organization {host.get('org') or 'unknown'}, country {host.get('country') or 'unknown'} (hosting geolocation).")
        if tls.get("available"):
            findings.append(f"TLS: {tls.get('version')}, issuer {tls.get('issuer')}, expires {tls.get('expires_at')} ({tls.get('days_until_expiry')} day(s) remaining).")
        else:
            findings.append(f"TLS: {tls.get('error') or 'not available'}.")
        missing_headers = [h.get("label") for h in http.get("security_headers") or [] if not h.get("present")]
        findings.append(f"HTTP: status {http.get('status_code') or 'not available'}; HTTPS {http.get('https')}; redirects: {len(http.get('redirect_chain') or [])}; missing security headers: {', '.join(missing_headers) or 'none'}.")
        findings.append(f"Technologies observed: {', '.join(http.get('technologies') or []) or 'none identified'}.")
        content = technical.get("content") or {}
        if content.get("title"):
            findings.append(f"Page title: {content['title']}")
        findings.append(f"Passive content indicators: {len(content.get('forms') or [])} form(s), {len(content.get('download_links') or [])} download link(s), {len(content.get('wallet_addresses', {}).get('btc', [])) + len(content.get('wallet_addresses', {}).get('eth', []))} wallet address(es).")
        return findings

    def _report_description(self, *, inv: WebsiteInvestigation, abuse_type: str, abuse_label: str, result: dict[str, Any], destination: dict[str, Any]) -> str:
        overall = result.get("overall") or {}
        classifications = result.get("classifications") or []
        positive = [c for c in classifications if c.get("score", 0) > 0]
        lines = [
            f"I am reporting the website {inv.url} (domain: {inv.hostname}) for suspected {abuse_label.lower()}.",
            "",
            f"Automated passive investigation on {datetime.now(UTC).date().isoformat()} produced a {str(overall.get('risk_level', 'unknown')).upper()} risk rating ({overall.get('risk_score', 0)}/100) with {overall.get('confidence', 0)}% confidence.",
            overall.get("assessment") or "",
            "",
            "Detected indicators by category:",
        ]
        for c in sorted(positive, key=lambda c: c.get("score", 0), reverse=True)[:6]:
            lines.append(f"- {c['label']}: {c['status'].replace('_', ' ')} (risk {c['risk_level']}, confidence {c['confidence']}%).")
        lines.append("")
        lines.append("Key evidence:")
        for e in (result.get("evidence") or [])[:10]:
            lines.append(f"- [{e.get('strength')}] {e.get('title')} ({e.get('source')}): {e.get('detail')}")
        lines.append("")
        lines.append("No exploitation, form submission or file download was performed during this investigation. All findings are passive observations and public threat-intelligence matches. Evidence references and technical details are attached to this report.")
        lines.append("")
        lines.append(f"Suggested reporting destination: {destination.get('name')} ({destination.get('url') or 'see destination details'}).")
        lines.append("This report is a technical assessment, not a legal determination. The submitter confirms the accuracy of the information before sending it to the chosen authority.")
        return "\n".join(line for line in lines if line is not None).strip()[:7800]

    async def list_reports(self, principal: Principal, *, investigation_id: str | None = None) -> list[dict[str, Any]]:
        authorize(principal, "website_intel:read")
        conditions = [AbuseReport.organization_id == principal.organization_id]
        if investigation_id:
            try:
                conditions.append(AbuseReport.investigation_id == uuid.UUID(str(investigation_id)))
            except ValueError:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid investigation id") from None
        rows = list(
            (
                await self.session.execute(select(AbuseReport).where(*conditions).order_by(AbuseReport.created_at.desc()).limit(200))
            )
            .scalars()
            .all()
        )
        return [_report_summary(row) for row in rows]

    async def get_report(self, principal: Principal, report_id: str) -> dict[str, Any]:
        authorize(principal, "website_intel:read")
        row = await self._get_report(principal, report_id)
        data = report_detail(row)
        inv = (
            await self.session.execute(
                select(WebsiteInvestigation).where(
                    WebsiteInvestigation.organization_id == principal.organization_id,
                    WebsiteInvestigation.id == row.investigation_id,
                )
            )
        ).scalar_one_or_none()
        data["investigation"] = investigation_summary(inv) if inv is not None else None
        return data

    async def update_report(self, principal: Principal, report_id: str, payload: dict[str, Any], *, request: Any = None) -> dict[str, Any]:
        authorize(principal, "website_intel:write")
        row = await self._get_report(principal, report_id)
        changed: list[str] = []
        if "description" in payload and payload["description"] is not None:
            description = str(payload["description"]).strip()
            if len(description) > 8000:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Description is too long (max 8000 characters)")
            row.description = description
            changed.append("description")
        if "comments" in payload and payload["comments"] is not None:
            comments = str(payload["comments"]).strip()
            if len(comments) > 4000:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Comments are too long (max 4000 characters)")
            row.comments = comments
            changed.append("comments")
        if "additional_evidence" in payload and payload["additional_evidence"] is not None:
            additions = payload["additional_evidence"]
            if not isinstance(additions, list):
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="additional_evidence must be a list")
            evidence = list(row.evidence or [])
            for item in additions[:MAX_EXTRA_EVIDENCE]:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("title") or "").strip()[:200]
                detail = str(item.get("detail") or "").strip()[:2000]
                source_url = str(item.get("source_url") or "").strip()[:1024]
                if source_url and not re.match(r"^https?://", source_url, re.I):
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Evidence source_url must start with http:// or https://")
                if not title and not detail:
                    continue
                evidence.append({
                    "category": "user_added", "title": title or "Additional evidence", "detail": detail,
                    "strength": "user_provided", "source": "User-provided evidence", "source_url": source_url,
                    "observed_at": datetime.now(UTC).isoformat(), "kind": "user_added",
                })
            row.evidence = evidence[:120]
            changed.append("additional_evidence")
        if "attachments" in payload and payload["attachments"] is not None:
            attachments = payload["attachments"]
            if not isinstance(attachments, list):
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="attachments must be a list")
            if len(attachments) > MAX_ATTACHMENTS:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=f"Maximum {MAX_ATTACHMENTS} screenshots per report")
            cleaned: list[dict[str, Any]] = []
            for item in attachments:
                if not isinstance(item, dict):
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid attachment")
                data_url = str(item.get("data_url") or "")
                if not data_url.startswith(ALLOWED_ATTACHMENT_PREFIXES):
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Screenshots must be PNG, JPEG or WebP images")
                if len(data_url) > MAX_ATTACHMENT_CHARS:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Screenshot is too large (max ~330 KB)")
                try:
                    base64.b64decode(data_url.split(",", 1)[1], validate=True)
                except Exception:  # noqa: BLE001
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid screenshot data") from None
                cleaned.append({"name": str(item.get("name") or "screenshot")[:120], "data_url": data_url, "size_chars": len(data_url)})
            row.attachments = cleaned
            changed.append("attachments")
        if payload.get("destination_key"):
            dest_key = str(payload["destination_key"])
            all_dest = await self._destination_rows(principal.organization_id)
            destination = next((d for d in all_dest if d["key"] == dest_key), None)
            if destination is None:
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown reporting destination")
            if row.abuse_type not in (destination.get("types") or []) and dest_key != "hosting_provider":
                raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Destination does not handle this abuse type")
            if dest_key == "hosting_provider" and not destination.get("url"):
                inv = await self._get_investigation(principal, str(row.investigation_id))
                domain = ((inv.result or {}).get("technical") or {}).get("domain") or {}
                contact = domain.get("registrar_abuse") if isinstance(domain, dict) else None
                if not contact:
                    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="No hosting provider abuse contact was found in RDAP data")
                destination = {**destination, "url": contact if str(contact).startswith("http") else None, "contact": contact}
            row.destination_key = destination["key"]
            row.destination_name = destination["name"]
            row.destination_url = destination.get("url")
            row.report = {**(row.report or {}), "destination": {"key": destination["key"], "name": destination["name"], "url": destination.get("url"), "region": destination.get("region"), "contact": destination.get("contact")}}
            changed.append("destination")
        snapshot = dict(row.report or {})
        snapshot["explanation_of_suspected_violation"] = row.description
        snapshot["comments"] = row.comments
        snapshot["evidence_references"] = [{"id": e.get("id"), "title": e.get("title"), "source": e.get("source"), "source_url": e.get("source_url"), "strength": e.get("strength"), "observed_at": e.get("observed_at")} for e in (row.evidence or [])]
        snapshot["attachment_count"] = len(row.attachments or [])
        row.report = snapshot
        if changed:
            row.status = "edited"
            await record_audit(
                self.session,
                organization_id=principal.organization_id,
                actor_id=principal.user_id,
                action="abuse_report_updated",
                resource_type="abuse_report",
                resource_id=row.id,
                changes={"fields": changed},
                request=request,
            )
        await self.session.commit()
        await self.session.refresh(row)
        return await self.get_report(principal, str(row.id))

    async def delete_report(self, principal: Principal, report_id: str, *, request: Any = None) -> None:
        authorize(principal, "website_intel:write")
        row = await self._get_report(principal, report_id)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="abuse_report_deleted",
            resource_type="abuse_report",
            resource_id=row.id,
            changes={"investigation_id": str(row.investigation_id)},
            request=request,
        )
        await self.session.delete(row)
        await self.session.commit()

    # ------------------------------------------------------------------ PDF

    async def investigation_pdf(self, principal: Principal, investigation_id: str) -> tuple[bytes, str]:
        authorize(principal, "website_intel:read")
        row = await self._get_investigation(principal, investigation_id)
        return render_investigation_pdf(row), f"blacktrace-website-investigation-{row.hostname}.pdf"

    async def report_pdf(self, principal: Principal, report_id: str) -> tuple[bytes, str]:
        authorize(principal, "website_intel:read")
        row = await self._get_report(principal, report_id)
        inv = await self._get_investigation(principal, str(row.investigation_id))
        return render_abuse_report_pdf(row, inv), f"blacktrace-abuse-report-{inv.hostname}.pdf"


# ------------------------------------------------------------------ PDF renderers


def _pdf_styles() -> tuple[Any, Any, Any, Any]:
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet

    styles = getSampleStyleSheet()
    title = ParagraphStyle("IntelTitle", parent=styles["Title"], textColor=colors.HexColor("#0A0B0D"), fontSize=17, spaceAfter=4)
    h2 = ParagraphStyle("IntelH2", parent=styles["Heading2"], textColor=colors.HexColor("#0A6B45"), fontSize=11.5, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("IntelBody", parent=styles["BodyText"], fontSize=8.8, leading=12)
    small = ParagraphStyle("IntelSmall", parent=styles["BodyText"], fontSize=7.2, leading=9.5, textColor=colors.HexColor("#4B5563"))
    return title, h2, body, small


def _table(rows: list[list[Any]], headers: list[str], widths: list[float], body_style: Any) -> Any:
    from reportlab.lib import colors
    from reportlab.platypus import Paragraph, Table, TableStyle

    wrapped = [[Paragraph(xml_escape(str(h)), body_style) for h in headers]]
    for row in rows:
        wrapped.append([Paragraph(xml_escape(str(c)), body_style) for c in row])
    table = Table(wrapped, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0A0B0D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CED6")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6F8")]),
        ])
    )
    return table


def _pdf_document(buffer: io.BytesIO, title: str) -> Any:
    from reportlab.lib.pagesizes import A4

    return _doc(buffer, title)


def _doc(buffer: io.BytesIO, title: str) -> Any:
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate

    return SimpleDocTemplate(buffer, pagesize=A4, leftMargin=16, rightMargin=16, topMargin=14, bottomMargin=16, title=title, author="BLACKTRACE")


def _footer_text(canvas: Any, doc: Any, text: str) -> None:
    from reportlab.lib.pagesizes import A4

    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColorRGB(0.35, 0.35, 0.35)
    canvas.drawString(16, 9, text)
    canvas.drawRightString(A4[0] - 16, 9, f"Page {doc.page}")
    canvas.restoreState()


def _investigation_story(row: WebsiteInvestigation, title_style: Any, h2: Any, body: Any, small: Any) -> list[Any]:
    from reportlab.platypus import Paragraph, Spacer

    result = row.result or {}
    overall = result.get("overall") or {}
    technical = result.get("technical") or {}
    domain = technical.get("domain") or {}
    dns = technical.get("dns") or {}
    tls = technical.get("tls") or {}
    http = technical.get("http") or {}
    hosting = technical.get("hosting") or []
    intel_data = result.get("intelligence") or {}
    story: list[Any] = []
    story.append(Paragraph("BLACKTRACE Website Threat Intelligence Report", title_style))
    story.append(Paragraph(xml_escape(f"Target: {row.url} | Domain: {row.hostname} | Investigated: {_iso(row.completed_at or row.created_at)}"), body))
    story.append(Paragraph(xml_escape("Real passive investigation - not a simulation, not a legal finding."), small))
    story.append(Spacer(1, 6))
    story.append(Paragraph("A. Overall Threat Assessment", h2))
    story.append(_table(
        [
            ["Risk score", f"{overall.get('risk_score', row.risk_score)}/100"],
            ["Risk level", str(overall.get("risk_level", row.risk_level)).upper()],
            ["Confidence", f"{overall.get('confidence', row.confidence)}%"],
            ["Top classification", str(overall.get("top_category_label") or "No indicators detected")],
            ["Status", str(overall.get("status") or "unknown")],
            ["Investigation status", row.status],
            ["Assessment", str(overall.get("assessment") or "")],
        ],
        ["Field", "Result"], [90, 390], body,
    ))
    story.append(Paragraph(xml_escape(str(overall.get("note") or "")), small))
    story.append(Paragraph("B. Technical Information", h2))
    if domain.get("availability") == "available":
        story.append(Paragraph(xml_escape(f"Registrar: {domain.get('registrar') or 'unknown'} | Created: {domain.get('created_at') or 'unknown'} | Expires: {domain.get('expires_at') or 'unknown'} | Domain age: {domain.get('age_days') if domain.get('age_days') is not None else 'unknown'} day(s) | Statuses: {', '.join(domain.get('statuses') or []) or 'none'}"), body))
    else:
        story.append(Paragraph(xml_escape(f"Domain registration: {domain.get('error') or 'Not available'}"), body))
    story.append(Paragraph(xml_escape(f"DNS: A={', '.join(dns.get('a') or []) or 'none'} | AAAA={', '.join(dns.get('aaaa') or []) or 'none'} | NS={', '.join((dns.get('ns') or [])[:6]) or 'none'} | MX={', '.join((dns.get('mx') or [])[:6]) or 'none'} | TXT={', '.join((dns.get('txt') or [])[:3]) or 'none'} | CAA={', '.join(dns.get('caa') or []) or 'none'} | resolver: {dns.get('resolver') or 'not available'}"), body))
    for host in hosting:
        if host.get("availability") == "available":
            story.append(Paragraph(xml_escape(f"Hosting: IP {host.get('ip')} | ASN {host.get('asn') or 'unknown'} | Org {host.get('org') or 'unknown'} | {host.get('city') or ''} {host.get('country') or ''} | approx. {host.get('lat')}, {host.get('lon')} (hosting geolocation, not operator location)"), body))
    story.append(Paragraph(xml_escape(f"TLS: {tls.get('version') if tls.get('available') else 'not available'} | issuer: {tls.get('issuer') or 'unknown'} | subject: {tls.get('subject') or 'unknown'} | expires: {tls.get('expires_at') or 'unknown'} ({tls.get('days_until_expiry') if tls.get('days_until_expiry') is not None else 'unknown'} day(s)) | error: {tls.get('error') or 'none'}"), body))
    story.append(Paragraph(xml_escape(f"HTTP: status {http.get('status_code') or 'not available'} | HTTPS: {http.get('https')} | final URL: {http.get('final_url') or 'not available'} | redirects: {len(http.get('redirect_chain') or [])} | error: {http.get('error') or 'none'}"), body))
    header_rows = [[h.get("label", ""), "present" if h.get("present") else "missing", h.get("value") or "-"] for h in (http.get("security_headers") or [])]
    if header_rows:
        story.append(Spacer(1, 4))
        story.append(_table(header_rows, ["Security header", "Status", "Observed value"], [130, 60, 290], body))
    story.append(Paragraph(xml_escape(f"Technologies: {', '.join(http.get('technologies') or []) or 'none identified'} | cookies observed: {http.get('cookies_count', 0)}"), body))
    story.append(Paragraph("C. Threat Intelligence", h2))
    provider_rows = [[p.get("provider", ""), p.get("status", ""), p.get("summary", "")] for p in intel_data.get("providers") or []]
    if provider_rows:
        story.append(_table(provider_rows, ["Provider", "Status", "Summary"], [90, 70, 320], body))
    story.append(Paragraph(xml_escape(f"Responded sources: {', '.join(intel_data.get('responded_sources') or []) or 'none'} | Contributed indicators: {', '.join(intel_data.get('contributed_sources') or []) or 'none'} | External lookup consent: {bool(row.external_intel_consent)}"), small))
    story.append(Paragraph("D. Abuse Classification", h2))
    classification_rows = []
    for c in result.get("classifications") or []:
        classification_rows.append([c.get("label", ""), c.get("status", ""), c.get("risk_level", ""), f"{c.get('confidence', 0)}%", "; ".join(f"[{e.get('strength')}] {e.get('title')}" for e in (c.get("evidence") or [])[:3]) or "-"])
    story.append(_table(classification_rows, ["Category", "Status", "Risk", "Conf.", "Why"], [105, 70, 40, 30, 235], body))
    story.append(Paragraph("E. Evidence", h2))
    evidence_rows = []
    for e in result.get("evidence") or []:
        evidence_rows.append([e.get("title", ""), e.get("strength", ""), e.get("source", ""), e.get("source_url") or "-", e.get("observed_at", ""), e.get("detail", "")])
    if evidence_rows:
        story.append(_table(evidence_rows, ["Evidence", "Strength", "Source", "Reference", "Observed", "Description"], [85, 45, 60, 80, 60, 150], small))
    else:
        story.append(Paragraph("No indicator evidence was found in the sources checked.", body))
    story.append(Paragraph("Technical observations", h2))
    for obs in result.get("observations") or []:
        story.append(Paragraph(xml_escape(f"{obs.get('title')}: {obs.get('detail')} (source: {obs.get('source')} {obs.get('source_url') or ''})"), small))
    return story


def render_investigation_pdf(row: WebsiteInvestigation) -> bytes:
    buffer = io.BytesIO()
    title_style, h2, body, small = _pdf_styles()
    doc = _doc(buffer, f"BLACKTRACE website investigation - {row.hostname}")
    story = _investigation_story(row, title_style, h2, body, small)
    doc.build(story, onFirstPage=lambda c, d: _footer_text(c, d, "BLACKTRACE - real passive website investigation - evidence-based indicators, not a legal finding"), onLaterPages=lambda c, d: _footer_text(c, d, "BLACKTRACE - real passive website investigation - evidence-based indicators, not a legal finding"))
    return buffer.getvalue()


def render_abuse_report_pdf(report: AbuseReport, investigation: WebsiteInvestigation) -> bytes:
    from reportlab.lib.utils import ImageReader
    from reportlab.platypus import Image, Paragraph, Spacer

    buffer = io.BytesIO()
    title_style, h2, body, small = _pdf_styles()
    doc = _doc(buffer, f"BLACKTRACE abuse report - {investigation.hostname}")
    story: list[Any] = []
    story.append(Paragraph("BLACKTRACE Official Abuse Report", title_style))
    story.append(Paragraph(xml_escape(f"{report.title} | Status: {report.status.upper()} | Prepared: {_iso(report.prepared_at or report.created_at)}"), body))
    story.append(Paragraph(xml_escape("NOT SUBMITTED AUTOMATICALLY. This is a user-reviewed draft. Submit it yourself through the official destination after confirming all details."), small))
    story.append(Spacer(1, 6))
    story.append(Paragraph("Report summary", h2))
    story.append(_table(
        [
            ["Website URL", investigation.url],
            ["Domain", investigation.hostname],
            ["Investigation date", _iso(investigation.completed_at or investigation.created_at) or ""],
            ["Suspected abuse type", report.abuse_label],
            ["Risk classification", f"{investigation.risk_level.upper()} ({investigation.risk_score}/100), confidence {investigation.confidence}%"],
            ["Recommended destination", f"{report.destination_name or 'n/a'} - {report.destination_url or 'no direct URL (see contact)'}"],
            ["Destination region", str((report.report or {}).get("destination", {}).get("region") or "international")],
        ],
        ["Field", "Value"], [120, 360], body,
    ))
    story.append(Paragraph("Explanation of the suspected violation (user editable)", h2))
    for paragraph in (report.description or "").split("\n"):
        if paragraph.strip():
            story.append(Paragraph(xml_escape(paragraph), body))
    story.append(Paragraph("Technical findings", h2))
    for finding in (report.report or {}).get("technical_findings") or []:
        story.append(Paragraph(xml_escape(f"- {finding}"), body))
    story.append(Paragraph("External intelligence results", h2))
    external = (report.report or {}).get("external_intelligence") or []
    if external:
        story.append(_table([[x.get("provider", ""), x.get("status", ""), x.get("summary", "")] for x in external], ["Provider", "Status", "Summary"], [110, 80, 290], body))
    else:
        story.append(Paragraph("No external providers were queried.", body))
    if report.comments:
        story.append(Paragraph("Comments", h2))
        story.append(Paragraph(xml_escape(report.comments), body))
    story.append(Paragraph("Evidence references", h2))
    evidence_rows = [[e.get("title", ""), e.get("strength", ""), e.get("source", ""), e.get("source_url") or "-", e.get("observed_at", ""), e.get("detail", "")] for e in (report.evidence or [])]
    if evidence_rows:
        story.append(_table(evidence_rows, ["Evidence", "Strength", "Source", "Reference", "Observed", "Description"], [85, 45, 60, 80, 60, 150], small))
    story.append(Paragraph("Additional evidence", h2))
    extra = [e for e in (report.evidence or []) if e.get("kind") == "user_added"]
    if extra:
        for e in extra:
            story.append(Paragraph(xml_escape(f"- {e.get('title')}: {e.get('detail')} ({e.get('source_url') or 'no URL'})"), body))
    else:
        story.append(Paragraph("No additional user evidence was added.", body))
    story.append(Paragraph("Attached screenshots", h2))
    attachments = report.attachments or []
    if attachments:
        for att in attachments:
            try:
                raw = base64.b64decode(str(att.get("data_url", "")).split(",", 1)[1])
                image = Image(ImageReader(io.BytesIO(raw)), width=480, height=270, kind="proportional")
                story.append(Paragraph(xml_escape(str(att.get("name") or "screenshot")), small))
                story.append(image)
                story.append(Spacer(1, 4))
            except Exception:  # noqa: BLE001
                story.append(Paragraph(xml_escape(f"{att.get('name') or 'screenshot'}: image could not be embedded."), small))
    else:
        story.append(Paragraph("No screenshots attached.", body))
    story.append(Paragraph("Disclaimer", h2))
    story.append(Paragraph(xml_escape(str((report.report or {}).get("disclaimer") or "This report is an evidence-based technical assessment, not a legal finding.")), small))
    story.append(Paragraph(xml_escape(f"Full investigation reference: BLACKTRACE investigation {investigation.id}. Attached investigation details follow."), small))
    story.append(Spacer(1, 8))
    story.extend(_investigation_story(investigation, title_style, h2, body, small))
    footer = "BLACKTRACE - abuse report draft - NOT submitted automatically - evidence-based indicators, not a legal finding"
    doc.build(story, onFirstPage=lambda c, d: _footer_text(c, d, footer), onLaterPages=lambda c, d: _footer_text(c, d, footer))
    return buffer.getvalue()


async def delete_all_reports_for_investigation(session: AsyncSession, organization_id: uuid.UUID, investigation_id: uuid.UUID) -> None:
    await session.execute(delete(AbuseReport).where(AbuseReport.organization_id == organization_id, AbuseReport.investigation_id == investigation_id))
