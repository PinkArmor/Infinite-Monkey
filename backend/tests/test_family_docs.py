"""docs/family_analyzers.md must list exactly the weaknesses and CWEs in code."""

import re
from pathlib import Path

import pytest

from app.infrastructure.analyzers.registry import FAMILY_ANALYZERS

DOC = (Path(__file__).resolve().parents[2] / "docs" / "family_analyzers.md").read_text(
    encoding="utf-8"
)


def family_section(family: str) -> str:
    match = re.search(rf"^### `{family}`.*?(?=^### |^## |\Z)", DOC, re.M | re.S)
    assert match, f"no section for {family}"
    return match.group(0)


@pytest.mark.parametrize("family", sorted(FAMILY_ANALYZERS))
def test_doc_table_matches_analyzer_weaknesses(family):
    section = family_section(family)
    documented = set(re.findall(r"^\| `([^`]+)` \|", section, re.M))
    assert documented == FAMILY_ANALYZERS[family].weaknesses


@pytest.mark.parametrize("family", sorted(FAMILY_ANALYZERS))
def test_doc_heading_lists_the_allowed_cwes(family):
    heading = family_section(family).splitlines()[0]
    assert set(re.findall(r"CWE-\d+", heading)) == FAMILY_ANALYZERS[family].allowed_cwes
