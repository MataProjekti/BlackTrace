"""Declarative scenario engine. Generates events only against recorded org assets. No network calls."""

from __future__ import annotations

import random
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

SCENARIO_DIR = Path(__file__).resolve().parent / "scenarios"


@dataclass(frozen=True)
class Stage:
    name: str
    at: float
    event_type: str
    severity: str
    mitre_tactic: str | None
    mitre_technique: str | None
    selector: dict[str, Any]
    count: int
    message: str


@dataclass(frozen=True)
class AutoIncident:
    title: str
    category: str
    severity: str


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    description: str
    duration_seconds: int
    stages: tuple[Stage, ...]
    auto_incident: AutoIncident | None = None


@dataclass
class PlannedEvent:
    offset_seconds: float
    event_type: str
    severity: str
    mitre_tactic: str | None
    mitre_technique: str | None
    asset_id: str | None
    asset_hostname: str | None
    message: str
    payload: dict[str, Any] = field(default_factory=dict)
    stage: str = ""


@lru_cache(maxsize=1)
def load_scenarios() -> dict[str, Scenario]:
    scenarios: dict[str, Scenario] = {}
    if not SCENARIO_DIR.exists():
        return scenarios
    for path in sorted(SCENARIO_DIR.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict) or not data.get("id"):
            continue
        stages: list[Stage] = []
        for raw in data.get("stages") or []:
            if not isinstance(raw, dict):
                continue
            stages.append(
                Stage(
                    name=str(raw.get("name") or "Stage"),
                    at=float(raw.get("at", 0.0)),
                    event_type=str(raw.get("event_type") or "config_change"),
                    severity=str(raw.get("severity") or "low"),
                    mitre_tactic=raw.get("mitre_tactic"),
                    mitre_technique=raw.get("mitre_technique"),
                    selector=dict(raw.get("selector") or {}),
                    count=max(1, int(raw.get("count", 1))),
                    message=str(raw.get("message") or ""),
                )
            )
        auto_raw = data.get("auto_incident")
        auto = None
        if isinstance(auto_raw, dict):
            auto = AutoIncident(
                title=str(auto_raw.get("title") or "Simulated incident"),
                category=str(auto_raw.get("category") or "other"),
                severity=str(auto_raw.get("severity") or "medium"),
            )
        scenario = Scenario(
            id=str(data["id"]),
            name=str(data.get("name") or data["id"]),
            description=str(data.get("description") or ""),
            duration_seconds=int(data.get("duration_seconds") or 30),
            stages=tuple(stages),
            auto_incident=auto,
        )
        scenarios[scenario.id] = scenario
    return scenarios


def get_scenario(scenario_id: str) -> Scenario | None:
    return load_scenarios().get(scenario_id)


def _asset_types(asset: dict[str, Any]) -> str:
    return str(asset.get("asset_type") or "").lower()


def _matches_selector(asset: dict[str, Any], selector: dict[str, Any]) -> bool:
    types = selector.get("asset_types")
    if types and _asset_types(asset) not in {str(t).lower() for t in types}:
        return False
    if selector.get("internet_facing") is True and not asset.get("internet_facing"):
        return False
    if selector.get("internet_facing") is False and asset.get("internet_facing"):
        return False
    envs = selector.get("environments")
    if envs and str(asset.get("environment") or "").lower() not in {str(e).lower() for e in envs}:
        return False
    return True


def select_stage_assets(
    stage: Stage,
    assets: list[dict[str, Any]],
    *,
    kev_assets: set[str],
    rng: random.Random,
) -> list[dict[str, Any]]:
    """Deterministically choose assets for a stage from recorded org assets only."""
    ordered = sorted(assets, key=lambda a: str(a.get("hostname") or ""))
    if not ordered:
        return []
    candidates = [a for a in ordered if _matches_selector(a, stage.selector)]
    prefer = stage.selector.get("prefer")
    preferred: list[dict[str, Any]] = []
    if prefer == "kev_exposed":
        preferred = [a for a in candidates if str(a.get("id")) in kev_assets]
    if preferred:
        candidates = preferred
    if not candidates:
        # Never select an asset outside the organization; fall back to recorded active assets.
        candidates = ordered
    wanted = max(1, int(stage.selector.get("count", 1)))
    if len(candidates) <= wanted:
        return candidates
    return rng.sample(candidates, wanted)


def plan_events(
    scenario: Scenario,
    assets: list[dict[str, Any]],
    *,
    seed: int,
    duration_seconds: float,
    speed_multiplier: float = 1.0,
    kev_findings_by_asset: dict[str, str] | None = None,
) -> tuple[list[PlannedEvent], list[str]]:
    """Pure deterministic planner. Same seed + assets + scenario => identical plan.

    `assets` entries: {"id": str, "hostname": str, "asset_type": str, "criticality": str,
                       "internet_facing": bool, "environment": str|None}
    """
    rng = random.Random(seed)
    kev_map = {str(k): str(v) for k, v in (kev_findings_by_asset or {}).items()}
    kev_assets = set(kev_map)
    ordered_assets = sorted(assets, key=lambda a: str(a.get("hostname") or ""))
    if not ordered_assets or not scenario.stages:
        return [], []
    duration = max(1.0, float(duration_seconds))
    speed = max(0.1, float(speed_multiplier))
    events: list[PlannedEvent] = []
    attack_path: list[str] = []
    for stage in scenario.stages:
        chosen = select_stage_assets(stage, ordered_assets, kev_assets=kev_assets, rng=rng)
        if not chosen:
            continue
        offset = round(max(0.0, min(stage.at, 1.0)) * duration / speed, 3)
        for index in range(stage.count):
            asset = chosen[index % len(chosen)]
            asset_id = str(asset["id"])
            if asset_id not in attack_path:
                attack_path.append(asset_id)
            payload: dict[str, Any] = {
                "simulated": True,
                "scenario": scenario.id,
                "scenario_name": scenario.name,
                "stage": stage.name,
                "event_type": stage.event_type,
                "asset_hostname": asset.get("hostname"),
                "message": stage.message,
                "sequence": index,
            }
            if stage.event_type == "vuln_exploit_attempt":
                cve = kev_map.get(asset_id)
                if cve:
                    payload["cve_id"] = cve
                    payload["is_kev"] = True
                    payload["message"] = f"{stage.message} (KEV {cve})"
            events.append(
                PlannedEvent(
                    offset_seconds=offset,
                    event_type=stage.event_type,
                    severity=stage.severity,
                    mitre_tactic=stage.mitre_tactic,
                    mitre_technique=stage.mitre_technique,
                    asset_id=asset_id,
                    asset_hostname=asset.get("hostname"),
                    message=stage.message,
                    payload=payload,
                    stage=stage.name,
                )
            )
    return events, attack_path
