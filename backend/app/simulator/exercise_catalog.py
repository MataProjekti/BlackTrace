"""Tabletop exercise catalog loader (12 interactive SOC exercises).

Content is purely fictional telemetry and multiple-choice decisions. No executable
content and no real targets are stored.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.simulator.malware_catalog import _normalize

DATA_DIR = Path(__file__).resolve().parent / "data" / "exercises"


def _normalize_exercise(raw: dict[str, Any]) -> dict[str, Any]:
    base = _normalize(raw)
    base["name"] = str(raw.get("title") or base["name"])
    base["title"] = str(raw.get("title") or base["name"])
    base["ui_style"] = str(raw.get("ui_style") or base["visual"])
    base["evidence"] = [
        {"label": str(item.get("label") or ""), "value": str(item.get("value") or "")}
        for item in (raw.get("evidence") or [])
    ]
    return base


@lru_cache(maxsize=1)
def load_exercise_catalog() -> dict[str, dict[str, Any]]:
    catalog: dict[str, dict[str, Any]] = {}
    if not DATA_DIR.exists():
        return catalog
    for path in sorted(DATA_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        item = _normalize_exercise(data)
        catalog[item["id"]] = item
    return catalog


def get_exercise(exercise_id: str) -> dict[str, Any] | None:
    return load_exercise_catalog().get(exercise_id)


def exercise_summaries() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in load_exercise_catalog().values():
        rows.append(
            {
                "id": item["id"],
                "title": item["title"],
                "name": item["name"],
                "category": item["category"],
                "severity": item["severity"],
                "color": item["color"],
                "accent": item["accent"],
                "visual": item["visual"],
                "ui_style": item["ui_style"],
                "tagline": item["tagline"],
                "stage_count": len(item["stages"]),
                "task_count": len(item["tasks"]),
                "mitre_techniques": [m["technique"] for m in item["mitre"] if m.get("technique")],
                "is_simulated": True,
            }
        )
    return rows
