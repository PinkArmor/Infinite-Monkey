from typing import Literal

from pydantic import BaseModel, Field

from app.domain.models.http_transaction import HttpTransaction


class SequenceItem(BaseModel):
    transaction: HttpTransaction
    role: Literal["anonymous", "low", "high"] | None = None
    step: int | None = Field(default=None, ge=0)


class SequenceAnalysisRequest(BaseModel):
    family: Literal["mfa", "vertical_access_control"]
    items: list[SequenceItem] = Field(min_length=2, max_length=10)
