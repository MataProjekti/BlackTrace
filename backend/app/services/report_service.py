"""Reports service (Phase 11): real data from DB, PDF via ReportLab, CSV export."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.models.alert import Alert
from app.models.asset_vulnerability import AssetVulnerability
from app.models.cve import Cve
from app.models.enums import IncidentStatus
from app.models.incident import Incident
from app.models.score_snapshot import GeneratedReport, SecurityScoreSnapshot
from app.models.security_event import SecurityEvent
from app.services.authz import Principal, authorize
from app.services.dashboard_service import _collect_org_state, _top_risky_assets, parse_range
from app.services.incident_service import compute_metrics
from app.models.incident_event import IncidentEvent

REPORT_TYPES = {"security", "vulnerability", "asset_risk", "incident"}
PERIOD_TYPES = {"weekly", "monthly", "custom"}


def _val(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def resolve_period(period_type: str, from_: datetime | None, to: datetime | None, now: datetime | None = None) -> tuple[datetime, datetime]:
    now = now or datetime.now(UTC)
    kind = (period_type or "weekly").lower()
    if kind == "weekly":
        return now - timedelta(days=7), now
    if kind == "monthly":
        return now - timedelta(days=30), now
    if kind == "custom":
        if from_ is None or to is None:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="custom period requires from and to")
        start = from_ if from_.tzinfo else from_.replace(tzinfo=UTC)
        end = to if to.tzinfo else to.replace(tzinfo=UTC)
        if end <= start:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="'to' must be after 'from'")
        return start, end
    raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="period type must be weekly, monthly or custom")


async def build_report_data(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    report_type: str,
    period_type: str,
    from_: datetime | None,
    to: datetime | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    start, end = resolve_period(period_type, from_, to, now=now)
    rtype = (report_type or "security").lower().replace("-", "_")
    if rtype not in REPORT_TYPES:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown report type")

    state = await _collect_org_state(session, organization_id, now)
    score = state["score_result"]

    # Incidents in period + previous period for month-over-month comparison.
    incidents = [i for i in state["incidents"] if start <= (i.detected_at if i.detected_at.tzinfo else i.detected_at.replace(tzinfo=UTC)) <= end]
    prev_start = start - (end - start)
    prev_incidents = [
        i
        for i in state["incidents"]
        if prev_start <= (i.detected_at if i.detected_at.tzinfo else i.detected_at.replace(tzinfo=UTC)) < start
    ]
    incident_ids = [i.id for i in incidents]
    events: list[IncidentEvent] = []
    if incident_ids:
        events = list(
            (
                await session.execute(
                    select(IncidentEvent).where(
                        IncidentEvent.organization_id == organization_id, IncidentEvent.incident_id.in_(incident_ids)
                    )
                )
            )
            .scalars()
            .all()
        )
    metrics = compute_metrics(incidents, events)
    by_category: dict[str, int] = {}
    for inc in incidents:
        key = _val(inc.category)
        by_category[key] = by_category.get(key, 0) + 1

    # Top 10 most frequent CVEs across this org's assets.
    freq_rows = (
        await session.execute(
            select(Cve.cve_id, Cve.severity, Cve.is_kev, func.count(func.distinct(AssetVulnerability.asset_id)).label("assets"))
            .join(AssetVulnerability, AssetVulnerability.cve_id == Cve.id)
            .where(AssetVulnerability.organization_id == organization_id)
            .group_by(Cve.cve_id, Cve.severity, Cve.is_kev)
            .order_by(func.count(func.distinct(AssetVulnerability.asset_id)).desc(), Cve.cve_id.asc())
            .limit(10)
        )
    ).all()
    top_cves = [
        {"cve_id": cve_id, "severity": _val(sev), "is_kev": bool(kev), "affected_assets": int(count)}
        for cve_id, sev, kev, count in freq_rows
    ]

    # KEV exposure: open findings on KEV entries.
    kev_assets: dict[str, set[str]] = {}
    hostname_by_id = {a.id: a.hostname for a in state["assets"]}
    for finding, cve in state["findings"]:
        if cve.is_kev and _val(finding.status) in {"needs_review", "new", "reviewed"}:
            kev_assets.setdefault(cve.cve_id, set()).add(hostname_by_id.get(finding.asset_id, str(finding.asset_id)))
    kev_exposure = [
        {"cve_id": cve_id, "affected_assets": sorted(hosts)} for cve_id, hosts in sorted(kev_assets.items())
    ]

    snapshots = list(
        (
            await session.execute(
                select(SecurityScoreSnapshot)
                .where(
                    SecurityScoreSnapshot.organization_id == organization_id,
                    SecurityScoreSnapshot.snapshot_date >= start.date(),
                    SecurityScoreSnapshot.snapshot_date <= end.date(),
                )
                .order_by(SecurityScoreSnapshot.snapshot_date.asc())
            )
        )
        .scalars()
        .all()
    )
    score_trend = [
        {"date": s.snapshot_date.isoformat(), "score": s.score, "open": (s.counters or {}).get("open", 0)} for s in snapshots
    ]

    # Simulated activity (clearly separated section, never mixed with real counts).
    sim_from = datetime.combine(start.date(), datetime.min.time(), tzinfo=UTC)
    sim_events = int(
        (
            await session.execute(
                select(func.count())
                .select_from(SecurityEvent)
                .where(
                    SecurityEvent.organization_id == organization_id,
                    SecurityEvent.is_simulated.is_(True),
                    SecurityEvent.occurred_at >= sim_from,
                    SecurityEvent.occurred_at <= end,
                )
            )
        ).scalar_one()
        or 0
    )
    sim_alerts = int(
        (
            await session.execute(
                select(func.count())
                .select_from(Alert)
                .where(
                    Alert.organization_id == organization_id,
                    Alert.is_simulated.is_(True),
                    Alert.triggered_at >= sim_from,
                    Alert.triggered_at <= end,
                )
            )
        ).scalar_one()
        or 0
    )
    sim_incidents = sum(1 for i in incidents if i.is_simulated)

    sla_tracked = state["sla_tracked"]
    sla_percent = round(((sla_tracked - state["sla_overdue"]) / sla_tracked) * 100.0, 1) if sla_tracked else 100.0
    prev_count = len(prev_incidents)
    cur_count = len(incidents)
    mom_change = (
        round(((cur_count - prev_count) / prev_count) * 100.0, 1) if prev_count else (None if cur_count == 0 else 100.0)
    )

    return {
        "report_type": rtype,
        "period_type": period_type,
        "organization_id": str(organization_id),
        "generated_at": now.isoformat(),
        "period": {"from": start.isoformat(), "to": end.isoformat()},
        "is_simulated": False,
        "executive_summary": {
            "security_score": score["score"],
            "score_band": score["band"],
            "open_vulnerabilities": state["open_count"],
            "total_findings": len(state["findings"]),
            "kev_open": state["kev_open"],
            "active_incidents": sum(1 for i in state["incidents"] if _val(i.status) in {"open", "investigating", "contained"}),
            "incidents_in_period": cur_count,
            "asset_count": len(state["assets"]),
            "sla_compliance_percent": sla_percent,
        },
        "score_breakdown": score["breakdown"],
        "score_trend": score_trend,
        "severity_distribution": state["severity_counters"],
        "remediation_status_counts": state["remediation_counts"],
        "top_cves": top_cves,
        "kev_exposure": kev_exposure,
        "top_risky_assets": _top_risky_assets(state, now),
        "sla_compliance": {"tracked": sla_tracked, "overdue": state["sla_overdue"], "percent": sla_percent},
        "mtta": metrics["mtta"],
        "mttc": metrics["mttc"],
        "mttr": metrics["mttr"],
        "incidents_by_category": by_category,
        "month_over_month": {
            "current_incidents": cur_count,
            "previous_incidents": prev_count,
            "change_percent": mom_change,
            "previous_period_from": prev_start.isoformat(),
            "previous_period_to": start.isoformat(),
        },
        "simulated_activity": {
            "label": "SIMULATED",
            "note": "Simulator-generated activity is listed separately and is never presented as real attacks.",
            "simulated_events": sim_events,
            "simulated_alerts": sim_alerts,
            "simulated_incidents": sim_incidents,
        },
        "methodology_notes": [
            "Security Score: see docs/SCORING.md (documented, deterministic formula from real recorded data).",
            "Vulnerability data: NVD CVE API 2.0 and CISA KEV. Findings: asset_software correlation (docs/INTEGRATIONS.md).",
            "Simulated activity is generated only against recorded organization assets and is always labeled SIMULATED.",
        ],
    }


def _table(rows: list[list[str]], headers: list[str], col_widths: list[float] | None = None) -> Any:
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, Table, TableStyle

    styles = getSampleStyleSheet()
    cell_style = styles["BodyText"]
    cell_style.fontSize = 8
    wrapped: list[list[Any]] = [[Paragraph(xml_escape(str(h)), styles["Heading4"]) for h in headers]]
    for row in rows:
        wrapped.append([Paragraph(xml_escape(str(c)), cell_style) for c in row])
    table = Table(wrapped, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0A0B0D")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CED6")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F4F6F8")]),
            ]
        )
    )
    return table


def render_pdf(data: dict[str, Any]) -> bytes:
    """Print-friendly dark-on-light PDF with page numbers, timestamp and methodology notes."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("BTTitle", parent=styles["Title"], textColor=colors.HexColor("#0A0B0D"), fontSize=20)
    h2 = ParagraphStyle("BTH2", parent=styles["Heading2"], textColor=colors.HexColor("#0A6B45"), fontSize=13, spaceBefore=10)
    body = ParagraphStyle("BTBody", parent=styles["BodyText"], fontSize=9, leading=12)

    def footer(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#4B5563"))
        canvas.drawString(
            18 * mm,
            10 * mm,
            f"BLACKTRACE — {data['report_type'].replace('_', ' ').title()} report | generated {data['generated_at']}",
        )
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=f"BLACKTRACE {data['report_type']} report",
        author="BLACKTRACE",
    )
    story: list[Any] = []
    story.append(Paragraph("BLACKTRACE Security Report", title_style))
    story.append(
        Paragraph(
            xml_escape(
                f"Type: {data['report_type']} | Period: {data['period']['from']} to {data['period']['to']} | "
                f"Generated: {data['generated_at']}"
            ),
            body,
        )
    )
    story.append(Spacer(1, 6))

    summary = data["executive_summary"]
    story.append(Paragraph("Executive summary", h2))
    story.append(
        Paragraph(
            xml_escape(
                f"Security Score: {summary['security_score']} ({summary['score_band']}). "
                f"Open vulnerabilities: {summary['open_vulnerabilities']} (KEV-listed open: {summary['kev_open']}). "
                f"Active incidents: {summary['active_incidents']} (in period: {summary['incidents_in_period']}). "
                f"Assets: {summary['asset_count']}. SLA compliance: {summary['sla_compliance_percent']}%."
            ),
            body,
        )
    )
    story.append(Spacer(1, 4))
    breakdown_rows = [
        [name.replace("_", " "), str(v["capped_penalty"]), str(v["cap"])] for name, v in data["score_breakdown"].items()
    ]
    story.append(_table(breakdown_rows, ["Score category", "Penalty applied", "Category cap"], [80 * mm, 45 * mm, 40 * mm]))

    story.append(Paragraph("Severity distribution (open findings)", h2))
    story.append(_table([[k, str(v)] for k, v in data["severity_distribution"].items()], ["Severity", "Count"], [80 * mm, 80 * mm]))

    story.append(Paragraph("Top 10 most frequent CVEs across assets", h2))
    story.append(
        _table(
            [[c["cve_id"], c["severity"], "YES" if c["is_kev"] else "no", str(c["affected_assets"])] for c in data["top_cves"]] or [["No findings", "", "", ""]],
            ["CVE", "Severity", "KEV", "Affected assets"],
            [50 * mm, 30 * mm, 25 * mm, 40 * mm],
        )
    )

    story.append(Paragraph("CISA KEV exposure", h2))
    kev_rows = [[k["cve_id"], ", ".join(k["affected_assets"])] for k in data["kev_exposure"]] or [["None", ""]]
    story.append(_table(kev_rows, ["CVE", "Affected recorded assets"], [45 * mm, 115 * mm]))

    story.append(Paragraph("Top riskiest assets", h2))
    asset_rows = [
        [a["hostname"], a["criticality"], str(a["risk_score"]), "; ".join(a["reasons"])] for a in data["top_risky_assets"]
    ] or [["No risky assets", "", "", ""]]
    story.append(_table(asset_rows, ["Asset", "Criticality", "Risk", "Reasons"], [35 * mm, 22 * mm, 18 * mm, 85 * mm]))

    story.append(Paragraph("Incident metrics and SLA", h2))
    metric_rows = [
        ["MTTA (hours)", str(data["mtta"]["overall_hours"]), str(data["mtta"]["sample_size"])],
        ["MTTC (hours)", str(data["mttc"]["overall_hours"]), str(data["mttc"]["sample_size"])],
        ["MTTR (hours)", str(data["mttr"]["overall_hours"]), str(data["mttr"]["sample_size"])],
        ["SLA compliance %", str(data["sla_compliance"]["percent"]), str(data["sla_compliance"]["tracked"])],
    ]
    story.append(_table(metric_rows, ["Metric", "Value", "Sample size"], [60 * mm, 45 * mm, 45 * mm]))
    story.append(Paragraph("Incidents by category", h2))
    story.append(
        _table([[k, str(v)] for k, v in data["incidents_by_category"].items()] or [["None", "0"]], ["Category", "Count"], [80 * mm, 60 * mm])
    )
    mom = data["month_over_month"]
    story.append(
        Paragraph(
            xml_escape(
                f"Month-over-month incidents: current {mom['current_incidents']}, previous {mom['previous_incidents']}, change {mom['change_percent']}%."
            ),
            body,
        )
    )

    sim = data["simulated_activity"]
    story.append(Paragraph("SIMULATED activity (separated from real data)", h2))
    sim_table = Table(
        [
            ["SIMULATED", "Events: %d" % sim["simulated_events"], "Alerts: %d" % sim["simulated_alerts"], "Incidents: %d" % sim["simulated_incidents"]]
        ],
        colWidths=[30 * mm, 40 * mm, 40 * mm, 45 * mm],
    )
    sim_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#FFC93C")),
                ("BACKGROUND", (1, 0), (-1, 0), colors.HexColor("#FFF7DC")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CED6")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(sim_table)
    story.append(Paragraph(xml_escape(sim["note"]), body))

    story.append(Paragraph("Methodology notes", h2))
    for note in data["methodology_notes"]:
        story.append(Paragraph(xml_escape(f"• {note}"), body))

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


def render_csv(data: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["section", "key", "value"])
    for key, value in data["executive_summary"].items():
        writer.writerow(["executive_summary", key, value])
    for key, value in data["severity_distribution"].items():
        writer.writerow(["severity_distribution", key, value])
    for cve in data["top_cves"]:
        writer.writerow(["top_cves", cve["cve_id"], f"severity={cve['severity']}; kev={cve['is_kev']}; assets={cve['affected_assets']}"])
    for asset in data["top_risky_assets"]:
        writer.writerow(["top_risky_assets", asset["hostname"], f"risk={asset['risk_score']}; reasons={' | '.join(asset['reasons'])}"])
    for key, value in data["simulated_activity"].items():
        writer.writerow(["SIMULATED_activity", key, value])
    return buffer.getvalue()


class ReportService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_report_data(self, principal: Principal, *, report_type: str, period_type: str, from_: datetime | None, to: datetime | None) -> dict[str, Any]:
        authorize(principal, "reports:read")
        return await build_report_data(
            self.session, principal.organization_id, report_type=report_type, period_type=period_type, from_=from_, to=to
        )

    async def generate(self, principal: Principal, *, report_type: str, period_type: str, fmt: str, from_: datetime | None, to: datetime | None, request: Any = None, created_by: uuid.UUID | None = None) -> dict[str, Any]:
        authorize(principal, "reports:write")
        data = await build_report_data(
            self.session, principal.organization_id, report_type=report_type, period_type=period_type, from_=from_, to=to
        )
        fmt = (fmt or "pdf").lower()
        if fmt == "pdf":
            content = render_pdf(data)
            mime = "application/pdf"
        elif fmt == "csv":
            content = render_csv(data).encode("utf-8")
            mime = "text/csv"
        else:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="format must be pdf or csv")
        filename = f"blacktrace-{report_type}-{period_type}-{date.today().isoformat()}.{fmt}"
        report = GeneratedReport(
            organization_id=principal.organization_id,
            report_type=report_type,
            period_start=date.fromisoformat(data["period"]["from"][:10]),
            period_end=date.fromisoformat(data["period"]["to"][:10]),
            fmt=fmt,
            filename=filename,
            created_by=created_by if created_by is not None else principal.user_id,
            content=content,
        )
        self.session.add(report)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="export",
            resource_type="report",
            resource_id=report.id,
            changes={"report_type": report_type, "format": fmt, "period_type": period_type},
            request=request,
        )
        await self.session.commit()
        return {
            "id": str(report.id),
            "report_type": report.report_type,
            "format": fmt,
            "filename": filename,
            "mime_type": mime,
            "size_bytes": len(content),
            "download_url": f"/api/v1/reports/{report.id}/download",
            "created_at": report.created_at,
            "data": data,
        }

    async def history(self, principal: Principal, *, limit: int = 50) -> list[dict[str, Any]]:
        authorize(principal, "reports:read")
        rows = list(
            (
                await self.session.execute(
                    select(GeneratedReport)
                    .where(GeneratedReport.organization_id == principal.organization_id)
                    .order_by(GeneratedReport.created_at.desc())
                    .limit(max(1, min(limit, 200)))
                )
            )
            .scalars()
            .all()
        )
        return [
            {
                "id": str(r.id),
                "report_type": r.report_type,
                "period_start": r.period_start.isoformat(),
                "period_end": r.period_end.isoformat(),
                "format": r.fmt,
                "filename": r.filename,
                "size_bytes": len(r.content),
                "created_at": r.created_at,
                "download_url": f"/api/v1/reports/{r.id}/download",
            }
            for r in rows
        ]

    async def get_file(self, principal: Principal, report_id: uuid.UUID) -> tuple[str, str, bytes]:
        authorize(principal, "reports:read")
        report = (
            await self.session.execute(
                select(GeneratedReport).where(
                    GeneratedReport.organization_id == principal.organization_id, GeneratedReport.id == report_id
                )
            )
        ).scalar_one_or_none()
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
        mime = "application/pdf" if report.fmt == "pdf" else "text/csv"
        return report.filename, mime, bytes(report.content)


async def generate_scheduled_reports(session: AsyncSession, period_type: str) -> dict[str, Any]:
    from app.models.organization import Organization

    org_ids = list((await session.execute(select(Organization.id).where(Organization.is_active.is_(True)))).scalars().all())
    created: list[str] = []
    for org_id in org_ids:
        for rtype in ("security",):
            data = await build_report_data(session, org_id, report_type=rtype, period_type=period_type, from_=None, to=None)
            content = render_pdf(data)
            filename = f"blacktrace-{rtype}-{period_type}-{date.today().isoformat()}.pdf"
            report = GeneratedReport(
                organization_id=org_id,
                report_type=rtype,
                period_start=date.fromisoformat(data["period"]["from"][:10]),
                period_end=date.fromisoformat(data["period"]["to"][:10]),
                fmt="pdf",
                filename=filename,
                created_by=None,
                content=content,
            )
            session.add(report)
            await session.flush()
            created.append(str(report.id))
    await session.commit()
    return {"period_type": period_type, "reports_created": len(created), "ids": created}


_ = (parse_range, Incident, IncidentStatus)
