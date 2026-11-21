"""Scenario manifest shared by the gateway, the pages, and the tests."""

from __future__ import annotations

import json
from pathlib import Path

_FILE = Path(__file__).with_name("scenarios.json")
_LAB = {"/lab/health", "/lab/reset", "/lab/run"}


def document() -> dict:
    return json.loads(_FILE.read_text(encoding="utf-8"))


def scenarios() -> list[dict]:
    return list(document()["scenarios"])


def php_cases() -> list[dict]:
    return list(document()["php_cases"])


def all_cases() -> list[dict]:
    return scenarios() + php_cases()


def cases_for(runtime: str) -> list[dict]:
    return [item for item in all_cases() if item["runtime"] == runtime]


def page(runtime: str) -> dict:
    return document()["pages"][runtime]


def routes_for(runtime: str) -> set[str]:
    listed = document()["routes"].get(runtime, [])
    return set(listed) | set(_LAB)
