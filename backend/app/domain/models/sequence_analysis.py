from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class SequenceItem(BaseModel):
    transaction: HttpTransaction
    role: Literal["anonymous", "low", "high"] | None = None
    step: int | None = Field(default=None, ge=0)


class SequenceAnalysisRequest(BaseModel):
    family: Literal[
        "mfa",
        "vertical_access_control",
        # Added 2026-11-28: the injection families need a pair to confirm a
        # boolean or timing oracle, which one transaction cannot show.
        "sql_injection",
        "nosql_injection",
    ]
    items: list[SequenceItem] = Field(min_length=2, max_length=10)
