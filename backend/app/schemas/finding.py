from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class FindingTransitionRequest(BaseModel):
    status: Literal["new", "reviewed", "accepted", "remediated"]
    justification: str | None = Field(default=None, max_length=4000)
    accepted_until: datetime | None = None
    note: str | None = Field(default=None, max_length=2000)


class FindingBulkTransitionRequest(FindingTransitionRequest):
    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
