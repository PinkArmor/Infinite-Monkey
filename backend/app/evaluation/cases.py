"""Labelled test-case fixtures: one captured transaction plus expected findings.

File layout: ``<cases_dir>/<family>/<id>.json``. See
``backend/tests/fixtures/cases/README.md`` for the format.
"""

import json
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, Field, model_validator

from app.domain.models.http_transaction import HttpTransaction

DEFAULT_CASES_DIR = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "cases"
# Independently labelled sets: the label comes from the target's own published
# documentation, so the reference must point at that documentation.
INDEPENDENT_SOURCES = {
    "lab_capture": ("portswigger.net", "/web-security/"),
    "juice_shop": ("github.com", "/juice-shop/juice-shop/"),
}
CHALLENGE_KEY = re.compile(r"\b\w+Challenge\b")


class TestCase(BaseModel):
    __test__ = False  # not a pytest class

    id: str = Field(min_length=1)
    family: str = Field(min_length=1)
    label: Literal["vulnerable", "benign"]
    reference: str = ""
    description: str = ""
    transaction: HttpTransaction
    expected: list[str] = Field(default_factory=list)
    dataset: Literal["regression", "lab_capture", "juice_shop"] = "regression"
    captured_at: AwareDatetime | None = None
    collected_by: str = ""

    @model_validator(mode="after")
    def label_matches_expected(self) -> "TestCase":
        if self.label == "benign" and self.expected:
            raise ValueError("benign cases must expect no findings")
        if self.label == "vulnerable" and not self.expected:
            raise ValueError("vulnerable cases must expect at least one finding")
        if self.dataset in INDEPENDENT_SOURCES:
            host, prefix = INDEPENDENT_SOURCES[self.dataset]
            source = urlsplit(self.reference)
            if (
                source.scheme != "https"
                or source.hostname != host
                or not source.path.startswith(prefix)
                or self.captured_at is None
                or not self.collected_by.strip()
                or not self.description.strip()
            ):
                raise ValueError(
                    f"{self.dataset} needs an HTTPS reference on {host}{prefix}, "
                    "captured_at with timezone, collected_by and description"
                )
            # Juice Shop publishes the label itself: the challenge key ties the
            # case to the row in challenges.yml that declares its category.
            if self.dataset == "juice_shop" and not CHALLENGE_KEY.search(
                self.description
            ):
                raise ValueError(
                    "juice_shop needs the challenge key (e.g. loginAdminChallenge) "
                    "in the description"
                )
        return self


class CaseFileError(ValueError):
    """A fixture file is not a valid test case."""


def load_cases(
    cases_dir: Path = DEFAULT_CASES_DIR,
    families: list[str] | None = None,
    dataset: str | None = None,
) -> list[TestCase]:
    """Load every ``*.json`` case, sorted by family then id."""
    cases: list[TestCase] = []
    seen: set[str] = set()
    for path in sorted(cases_dir.glob("*/*.json")):
        try:
            case = TestCase.model_validate(json.loads(path.read_text("utf-8")))
        except ValueError as exc:
            raise CaseFileError(f"{path}: {exc}") from exc
        if case.family != path.parent.name:
            raise CaseFileError(
                f"{path}: family {case.family!r} must match folder {path.parent.name!r}"
            )
        if case.id in seen:
            raise CaseFileError(f"{path}: duplicate case id {case.id!r}")
        seen.add(case.id)
        if (families is None or case.family in families) and (
            dataset is None or case.dataset == dataset
        ):
            cases.append(case)
    return sorted(cases, key=lambda c: (c.family, c.id))
