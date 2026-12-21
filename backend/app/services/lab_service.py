"""Simulation session service: start, grade, report, history, compare, delete, PDF.

All sessions are labeled simulations (is_simulated=true, source='simulator'). The
server never sends correct answers to the browser before a submission is graded.
"""

from __future__ import annotations

import io
import uuid
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from fastapi import HTTPException, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.models.lab import SimulationSession
from app.simulator.exercise_catalog import exercise_summaries, get_exercise, load_exercise_catalog
from app.simulator.malware_catalog import (
    DIFFICULTIES,
    DIFFICULTY_MULTIPLIER,
    get_malware,
    load_malware_catalog,
    malware_summaries,
)
from app.services.authz import Principal, authorize

MODULES = {"malware", "exercise", "website_attack"}
GRADE_BANDS = (
    (90, "S", "excellent"),
    (80, "A", "strong"),
    (65, "B", "good"),
    (50, "C", "developing"),
    (0, "D", "needs review"),
)


def _public_content(item: dict[str, Any], *, difficulty: str) -> dict[str, Any]:
    """Strip answer keys before the exercise is submitted."""
    show_hints = difficulty in {"beginner", "intermediate"}
    return {
        "id": item["id"],
        "name": item["name"],
        "title": item.get("title", item["name"]),
        "category": item["category"],
        "severity": item["severity"],
        "color": item["color"],
        "accent": item["accent"],
        "visual": item["visual"],
        "ui_style": item.get("ui_style", item["visual"]),
        "tagline": item["tagline"],
        "description": item["description"],
        "mitre": item["mitre"],
        "stages": item["stages"],
        "artifacts": item.get("artifacts", {}),
        "evidence": item.get("evidence", []),
        "detections": item.get("detections", []),
        "defenses": item.get("defenses", []),
        "learning_objectives": item.get("learning_objectives", []),
        "difficulty": difficulty,
        "hints_visible": show_hints,
        "tasks": [
            {
                "id": task["id"],
                "type": task["type"],
                "prompt": task["prompt"],
                "options": task["options"],
                "points": task["points"],
                "mitre": task.get("mitre", ""),
                "hint": task["hint"] if show_hints else "",
            }
            for task in item["tasks"]
        ],
        "containment": [
            {"id": action["id"], "label": action["label"], "detail": action["detail"]}
            for action in item["containment"]
        ],
        "is_simulated": True,
        "source": "simulator",
    }


def _max_score(item: dict[str, Any], difficulty: str) -> int:
    multiplier = DIFFICULTY_MULTIPLIER[difficulty]
    task_points = sum(task["points"] for task in item["tasks"])
    containment_points = 10 * sum(1 for action in item["containment"] if action["correct"])
    return int(round((task_points + containment_points) * multiplier))


def max_score_for(item: dict[str, Any], difficulty: str) -> int:
    return _max_score(item, difficulty)


def grade_submission(
    item: dict[str, Any],
    *,
    answers: list[dict[str, Any]],
    containment: list[str],
    difficulty: str,
    elapsed_seconds: int | None = None,
) -> dict[str, Any]:
    multiplier = DIFFICULTY_MULTIPLIER[difficulty]
    answer_map: dict[str, set[int]] = {}
    for entry in answers:
        task_id = str(entry.get("task_id") or "")
        selected = entry.get("selected") or []
        if not task_id:
            continue
        answer_map[task_id] = {int(v) for v in selected if isinstance(v, int) or str(v).isdigit()}

    task_results: list[dict[str, Any]] = []
    raw_task_points = 0.0
    all_tasks_correct = True
    for task in item["tasks"]:
        selected = sorted(answer_map.get(task["id"], set()))
        correct = sorted(task["correct"])
        is_correct = selected == correct
        if is_correct:
            raw_task_points += task["points"]
        else:
            all_tasks_correct = False
        task_results.append(
            {
                "task_id": task["id"],
                "prompt": task["prompt"],
                "type": task["type"],
                "selected": selected,
                "correct": correct,
                "selected_labels": [task["options"][i] for i in selected if 0 <= i < len(task["options"])],
                "correct_labels": [task["options"][i] for i in correct if 0 <= i < len(task["options"])],
                "is_correct": is_correct,
                "points_awarded": task["points"] if is_correct else 0,
                "points": task["points"],
                "explanation": task["explanation"],
                "hint": task["hint"],
                "mitre": task.get("mitre", ""),
            }
        )

    selected_containment = set(containment)
    valid_ids = {action["id"] for action in item["containment"]}
    selected_containment &= valid_ids
    containment_results: list[dict[str, Any]] = []
    raw_containment_points = 0
    correct_actions = {action["id"] for action in item["containment"] if action["correct"]}
    for action in item["containment"]:
        is_selected = action["id"] in selected_containment
        if action["correct"] and is_selected:
            raw_containment_points += 10
        elif not action["correct"] and is_selected:
            raw_containment_points -= 5
        containment_results.append(
            {
                "id": action["id"],
                "label": action["label"],
                "detail": action["detail"],
                "selected": is_selected,
                "correct": action["correct"],
                "is_good_choice": is_selected == action["correct"],
                "explanation": action["explanation"],
            }
        )
    raw_containment_points = max(0, raw_containment_points)

    max_score = _max_score(item, difficulty)
    raw_total = raw_task_points + raw_containment_points
    score = int(round(min(raw_total, max_score / multiplier) * multiplier))
    score = max(0, min(score, max_score))
    percent = round((score / max_score) * 100.0, 1) if max_score else 0.0
    grade, band = next((g, b) for threshold, g, b in GRADE_BANDS if percent >= threshold)

    clean_containment = selected_containment == correct_actions
    achievements: list[dict[str, str]] = []
    if percent >= 90:
        achievements.append({"id": "sharp_analyst", "title": "Sharp Analyst", "description": "Scored 90% or higher on the simulation."})
    if all_tasks_correct:
        achievements.append({"id": "threat_hunter", "title": "Threat Hunter", "description": "Every investigation question answered correctly."})
    if clean_containment:
        achievements.append({"id": "clean_containment", "title": "Clean Containment", "description": "Selected exactly the right containment actions."})
    if elapsed_seconds is not None and elapsed_seconds <= 240 and percent >= 70:
        achievements.append({"id": "rapid_responder", "title": "Rapid Responder", "description": "Finished in under four minutes with a strong score."})
    recommendations: list[str] = []
    missed = [result for result in task_results if not result["is_correct"]]
    if missed:
        recommendations.append("Review the explanations for the missed questions and the related detection guidance.")
    if not clean_containment:
        recommendations.append("Re-run the containment step and compare your choices with the graded actions.")
    recommendations.extend(item.get("defenses", [])[:3])

    return {
        "module": "simulator",
        "title": item.get("title", item["name"]),
        "scenario_id": item["id"],
        "category": item["category"],
        "severity": item["severity"],
        "difficulty": difficulty,
        "score": score,
        "max_score": max_score,
        "percent": percent,
        "grade": grade,
        "band": band,
        "elapsed_seconds": elapsed_seconds,
        "is_simulated": True,
        "source": "simulator",
        "note": "SIMULATED exercise. All telemetry, indicators and targets are fictional. No real system or network was accessed.",
        "summary": f"Completed {item.get('title', item['name'])} on {difficulty} difficulty with a score of {score}/{max_score} ({percent}%).",
        "tasks": task_results,
        "containment": containment_results,
        "clean_containment": clean_containment,
        "achievements": achievements,
        "recommendations": recommendations,
        "detections": item.get("detections", []),
        "defenses": item.get("defenses", []),
        "learning_objectives": item.get("learning_objectives", []),
        "mitre": item.get("mitre", []),
        "artifacts": item.get("artifacts", {}),
        "evidence": item.get("evidence", []),
        "stages": [{"name": stage["name"], "description": stage["description"]} for stage in item["stages"]],
    }


def session_summary(session: SimulationSession) -> dict[str, Any]:
    result = session.result or {}
    return {
        "id": str(session.id),
        "module": session.module,
        "scenario_id": session.scenario_id,
        "title": session.title,
        "category": session.category,
        "difficulty": session.difficulty,
        "status": session.status,
        "score": session.score,
        "max_score": session.max_score,
        "percent": result.get("percent"),
        "grade": result.get("grade"),
        "elapsed_seconds": session.elapsed_seconds,
        "target_url": session.target_url,
        "achievements": result.get("achievements", []),
        "risk_level": result.get("analysis", {}).get("risk_level") if session.module == "website_attack" else None,
        "is_simulated": True,
        "source": "simulator",
        "started_at": session.created_at,
        "completed_at": session.completed_at,
    }


def session_detail(session: SimulationSession) -> dict[str, Any]:
    data = session_summary(session)
    data["result"] = session.result or {}
    return data


class LabService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # ---------------------------------------------------------------- catalogs
    def malware_catalog(self, principal: Principal) -> list[dict[str, Any]]:
        authorize(principal, "simulator:read")
        return malware_summaries()

    def malware_detail(self, principal: Principal, malware_id: str, difficulty: str = "beginner") -> dict[str, Any]:
        authorize(principal, "simulator:read")
        if difficulty not in DIFFICULTIES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown difficulty")
        item = get_malware(malware_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Malware scenario not found")
        content = _public_content(item, difficulty=difficulty)
        content["max_score"] = _max_score(item, difficulty)
        content["difficulty_multiplier"] = DIFFICULTY_MULTIPLIER[difficulty]
        content["achievements_catalog"] = [
            {"id": "sharp_analyst", "title": "Sharp Analyst", "description": "Score 90% or higher."},
            {"id": "threat_hunter", "title": "Threat Hunter", "description": "Answer every question correctly."},
            {"id": "clean_containment", "title": "Clean Containment", "description": "Select exactly the right containment actions."},
            {"id": "rapid_responder", "title": "Rapid Responder", "description": "Finish fast with a strong score."},
        ]
        return content

    def exercise_catalog(self, principal: Principal) -> list[dict[str, Any]]:
        authorize(principal, "simulator:read")
        return exercise_summaries()

    def exercise_detail(self, principal: Principal, exercise_id: str, difficulty: str = "beginner") -> dict[str, Any]:
        authorize(principal, "simulator:read")
        if difficulty not in DIFFICULTIES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown difficulty")
        item = get_exercise(exercise_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Exercise not found")
        content = _public_content(item, difficulty=difficulty)
        content["max_score"] = _max_score(item, difficulty)
        content["difficulty_multiplier"] = DIFFICULTY_MULTIPLIER[difficulty]
        return content

    # ---------------------------------------------------------------- sessions
    async def start_session(
        self,
        principal: Principal,
        *,
        module: str,
        scenario_id: str,
        difficulty: str,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        if module not in {"malware", "exercise"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unsupported simulation module")
        if difficulty not in DIFFICULTIES:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown difficulty")
        item = get_malware(scenario_id) if module == "malware" else get_exercise(scenario_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scenario not found")
        row = SimulationSession(
            organization_id=principal.organization_id,
            created_by=principal.user_id,
            module=module,
            scenario_id=scenario_id,
            title=item.get("title", item["name"]),
            category=item["category"],
            difficulty=difficulty,
            status="in_progress",
            score=0,
            max_score=_max_score(item, difficulty),
            result={"is_simulated": True, "source": "simulator"},
        )
        self.session.add(row)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulation_started",
            resource_type="simulation_session",
            resource_id=row.id,
            changes={"module": module, "scenario_id": scenario_id, "difficulty": difficulty},
            request=request,
        )
        await self.session.commit()
        return {
            "session": session_summary(row),
            "content": _public_content(item, difficulty=difficulty) | {"max_score": _max_score(item, difficulty)},
        }

    async def submit_session(
        self,
        principal: Principal,
        session_id: uuid.UUID,
        *,
        answers: list[dict[str, Any]],
        containment: list[str],
        elapsed_seconds: int | None = None,
        request: Any = None,
    ) -> dict[str, Any]:
        authorize(principal, "simulator:write")
        row = (
            await self.session.execute(
                select(SimulationSession).where(
                    SimulationSession.organization_id == principal.organization_id,
                    SimulationSession.id == session_id,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation session not found")
        if row.status == "completed":
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Simulation session is already completed")
        if row.module not in {"malware", "exercise"}:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="This session cannot be graded")
        item = get_malware(row.scenario_id) if row.module == "malware" else get_exercise(row.scenario_id)
        if item is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scenario not found")
        safe_elapsed = None if elapsed_seconds is None else max(0, min(int(elapsed_seconds), 86_400))
        report = grade_submission(
            item,
            answers=answers,
            containment=containment,
            difficulty=row.difficulty,
            elapsed_seconds=safe_elapsed,
        )
        report["module"] = row.module
        report["completed_at"] = datetime.now(UTC).isoformat()
        row.status = "completed"
        row.score = report["score"]
        row.max_score = report["max_score"]
        row.elapsed_seconds = safe_elapsed
        row.result = report
        row.completed_at = datetime.now(UTC)
        self.session.add(row)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulation_completed",
            resource_type="simulation_session",
            resource_id=row.id,
            changes={"module": row.module, "scenario_id": row.scenario_id, "score": row.score, "max_score": row.max_score},
            request=request,
        )
        await self.session.commit()
        return session_detail(row)

    async def record_completed(
        self,
        principal: Principal,
        *,
        module: str,
        scenario_id: str,
        title: str,
        category: str,
        difficulty: str,
        score: int,
        max_score: int,
        result: dict[str, Any],
        target_url: str | None = None,
        request: Any = None,
    ) -> SimulationSession:
        row = SimulationSession(
            organization_id=principal.organization_id,
            created_by=principal.user_id,
            module=module,
            scenario_id=scenario_id,
            title=title,
            category=category,
            difficulty=difficulty,
            status="completed",
            score=score,
            max_score=max_score,
            target_url=target_url,
            result=result,
            is_simulated=True,
            source="simulator",
            completed_at=datetime.now(UTC),
        )
        self.session.add(row)
        await self.session.flush()
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulation_completed",
            resource_type="simulation_session",
            resource_id=row.id,
            changes={"module": module, "scenario_id": scenario_id, "score": score},
            request=request,
        )
        await self.session.commit()
        return row

    async def list_sessions(self, principal: Principal, *, module: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        authorize(principal, "simulator:read")
        stmt = select(SimulationSession).where(SimulationSession.organization_id == principal.organization_id)
        if module:
            stmt = stmt.where(SimulationSession.module == module)
        stmt = stmt.order_by(SimulationSession.created_at.desc()).limit(max(1, min(limit, 300)))
        rows = list((await self.session.execute(stmt)).scalars().all())
        return [session_summary(row) for row in rows]

    async def get_session(self, principal: Principal, session_id: uuid.UUID) -> dict[str, Any]:
        authorize(principal, "simulator:read")
        row = await self._load(principal, session_id)
        return session_detail(row)

    async def _load(self, principal: Principal, session_id: uuid.UUID) -> SimulationSession:
        row = (
            await self.session.execute(
                select(SimulationSession).where(
                    SimulationSession.organization_id == principal.organization_id,
                    SimulationSession.id == session_id,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation session not found")
        return row

    async def compare(self, principal: Principal, ids: list[uuid.UUID]) -> dict[str, Any]:
        authorize(principal, "simulator:read")
        if len(ids) < 2 or len(ids) > 4:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Select 2 to 4 simulations to compare")
        rows: list[SimulationSession] = []
        for session_id in ids:
            rows.append(await self._load(principal, session_id))
        rows.sort(key=lambda r: (r.created_at, r.id))
        items = []
        for row in rows:
            result = row.result or {}
            items.append(
                {
                    "id": str(row.id),
                    "module": row.module,
                    "scenario_id": row.scenario_id,
                    "title": row.title,
                    "difficulty": row.difficulty,
                    "score": row.score,
                    "max_score": row.max_score,
                    "percent": result.get("percent", round((row.score / row.max_score) * 100, 1) if row.max_score else 0),
                    "grade": result.get("grade"),
                    "elapsed_seconds": row.elapsed_seconds,
                    "achievements": [a.get("title") for a in result.get("achievements", [])],
                    "completed_at": row.completed_at,
                    "is_simulated": True,
                }
            )
        percents = [item["percent"] or 0 for item in items]
        return {
            "sessions": items,
            "count": len(items),
            "best_percent": max(percents),
            "average_percent": round(sum(percents) / len(percents), 1),
            "is_simulated": True,
            "note": "Comparison of SIMULATED exercises only.",
        }

    async def delete_session(self, principal: Principal, session_id: uuid.UUID, *, request: Any = None) -> None:
        authorize(principal, "simulator:write")
        row = await self._load(principal, session_id)
        await self.session.delete(row)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulation_deleted",
            resource_type="simulation_session",
            resource_id=session_id,
            changes={"module": row.module, "scenario_id": row.scenario_id},
            request=request,
        )
        await self.session.commit()

    async def delete_all(self, principal: Principal, *, module: str | None = None, request: Any = None) -> dict[str, Any]:
        authorize(principal, "simulator:reset")
        clauses = [SimulationSession.organization_id == principal.organization_id]
        if module:
            clauses.append(SimulationSession.module == module)
        count = int(
            (await self.session.execute(select(func.count()).select_from(SimulationSession).where(*clauses))).scalar_one()
            or 0
        )
        await self.session.execute(delete(SimulationSession).where(*clauses))
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="simulation_history_cleared",
            resource_type="simulation_session",
            changes={"deleted": count, "module": module or "all"},
            request=request,
        )
        await self.session.commit()
        return {"deleted": count, "module": module or "all", "organization_id": str(principal.organization_id)}

    async def get_pdf(self, principal: Principal, session_id: uuid.UUID, *, request: Any = None) -> tuple[str, bytes]:
        authorize(principal, "simulator:read")
        row = await self._load(principal, session_id)
        if row.status != "completed" or not row.result:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Simulation is not completed yet")
        content = render_session_pdf(row)
        await record_audit(
            self.session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action="export",
            resource_type="simulation_report",
            resource_id=row.id,
            changes={"module": row.module, "scenario_id": row.scenario_id},
            request=request,
        )
        await self.session.commit()
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in row.scenario_id)[:60]
        return f"blacktrace-simulation-{row.module}-{safe}.pdf", content


def render_session_pdf(row: SimulationSession) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    result = row.result or {}
    buffer = io.BytesIO()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("SimTitle", parent=styles["Title"], textColor=colors.HexColor("#0A0B0D"), fontSize=18)
    h2 = ParagraphStyle("SimH2", parent=styles["Heading2"], textColor=colors.HexColor("#0A6B45"), fontSize=12, spaceBefore=10)
    body = ParagraphStyle("SimBody", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("SimSmall", parent=styles["BodyText"], fontSize=7.5, leading=10, textColor=colors.HexColor("#4B5563"))

    def footer(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#4B5563"))
        canvas.drawString(18 * mm, 10 * mm, "BLACKTRACE - SIMULATED incident report - not a real attack")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    def table(rows: list[list[str]], headers: list[str], widths: list[float]) -> Table:
        wrapped = [[Paragraph(xml_escape(str(h)), styles["Heading4"]) for h in headers]]
        for row in rows:
            wrapped.append([Paragraph(xml_escape(str(c)), body) for c in row])
        t = Table(wrapped, colWidths=widths, repeatRows=1)
        t.setStyle(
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
        return t

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=f"BLACKTRACE simulated report - {row.title}",
        author="BLACKTRACE",
    )
    story: list[Any] = []
    story.append(Paragraph("BLACKTRACE Simulation Incident Report", title_style))
    banner = Table(
        [["SIMULATED", "This report describes a fictional exercise. No real system, target or person was attacked."]],
        colWidths=[28 * mm, 138 * mm],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#FFC93C")),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#FFF7DC")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CED6")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(Spacer(1, 4))
    story.append(banner)
    story.append(Spacer(1, 6))
    story.append(Paragraph(xml_escape(row.title), h2))
    story.append(
        Paragraph(
            xml_escape(
                f"Module: {row.module} | Scenario: {row.scenario_id} | Difficulty: {row.difficulty} | "
                f"Status: {row.status} | Score: {row.score}/{row.max_score}"
                + (f" ({result.get('percent')}% - grade {result.get('grade')})" if result.get("percent") is not None else "")
            ),
            body,
        )
    )
    if result.get("summary"):
        story.append(Paragraph(xml_escape(str(result["summary"])), body))
    if row.target_url:
        story.append(Paragraph(xml_escape(f"Target (passive analysis only): {row.target_url}"), body))

    if result.get("tasks"):
        story.append(Paragraph("Investigation questions", h2))
        rows = []
        for task in result["tasks"]:
            rows.append(
                [
                    task["prompt"],
                    "CORRECT" if task["is_correct"] else "MISSED",
                    "; ".join(task.get("selected_labels", [])) or "(no answer)",
                    "; ".join(task.get("correct_labels", [])),
                ]
            )
        story.append(table(rows, ["Question", "Result", "Your answer", "Correct answer"], [55 * mm, 18 * mm, 47 * mm, 46 * mm]))
        explanations = [f"{t['prompt']}: {t['explanation']}" for t in result["tasks"]]
        story.append(Spacer(1, 3))
        for line in explanations:
            story.append(Paragraph(xml_escape(f"- {line}"), small))

    if result.get("containment"):
        story.append(Paragraph("Containment and response decisions", h2))
        rows = []
        for action in result["containment"]:
            rows.append(
                [
                    action["label"],
                    "correct" if action["correct"] else "not recommended",
                    "YES" if action["selected"] else "no",
                    action["explanation"],
                ]
            )
        story.append(table(rows, ["Action", "Assessment", "Selected", "Reason"], [42 * mm, 22 * mm, 16 * mm, 86 * mm]))

    if result.get("achievements"):
        story.append(Paragraph("Achievements", h2))
        for achievement in result["achievements"]:
            story.append(Paragraph(xml_escape(f"- {achievement.get('title')}: {achievement.get('description')}"), body))

    if result.get("mitre"):
        story.append(Paragraph("MITRE ATT&CK mapping", h2))
        rows = [[m.get("tactic", ""), m.get("technique", ""), m.get("name", "")] for m in result["mitre"]]
        story.append(table(rows, ["Tactic", "Technique", "Name"], [45 * mm, 30 * mm, 91 * mm]))

    for key, heading in (("detections", "Detection mechanisms"), ("defenses", "Recommended defenses"), ("learning_objectives", "Learning objectives")):
        values = result.get(key) or []
        if values:
            story.append(Paragraph(heading, h2))
            for value in values:
                story.append(Paragraph(xml_escape(f"- {value}"), body))

    if result.get("analysis"):
        analysis = result["analysis"]
        story.append(Paragraph("Passive website analysis", h2))
        story.append(
            Paragraph(
                xml_escape(
                    f"URL: {analysis.get('url')} | Risk: {analysis.get('risk_level')} ({analysis.get('risk_score')}/100) | "
                    f"Scope: {analysis.get('scope', 'passive observation')}"
                ),
                body,
            )
        )
        findings = analysis.get("findings") or []
        if findings:
            rows = [[f.get("severity", ""), f.get("title", ""), f.get("recommendation", "")] for f in findings]
            story.append(table(rows, ["Severity", "Finding", "Recommendation"], [20 * mm, 62 * mm, 84 * mm]))
        stages = result.get("stages") or []
        if stages:
            story.append(Paragraph("Hypothetical attack timeline (SIMULATED, no exploitation performed)", h2))
            rows = [[str(s.get("order", "")), s.get("name", ""), s.get("description", ""), s.get("risk_level", "")] for s in stages]
            story.append(table(rows, ["#", "Stage", "Scenario", "Risk"], [8 * mm, 35 * mm, 103 * mm, 20 * mm]))

    if result.get("recommendations"):
        story.append(Paragraph("Recommendations", h2))
        for rec in result["recommendations"]:
            story.append(Paragraph(xml_escape(f"- {rec}"), body))

    story.append(Spacer(1, 6))
    story.append(Paragraph(xml_escape(str(result.get("note", "SIMULATED exercise."))), small))
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


_ = (load_malware_catalog, load_exercise_catalog, MODULES)
