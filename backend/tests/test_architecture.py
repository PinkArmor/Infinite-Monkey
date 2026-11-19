"""Guard the Ports-and-Adapters dependency direction and the shared context."""

import ast
from pathlib import Path

import pytest

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common import context as context_module
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.registry import build_family_suite

APP = Path(__file__).resolve().parents[1] / "app"
FORBIDDEN = {
    # layer: module prefixes it must not import
    "domain": ("app.services", "app.infrastructure", "app.api", "app.main", "fastapi"),
    "infrastructure": ("app.services", "app.api", "app.main", "fastapi"),
}
# Pre-existing XSS analyzers on main that still import app.services helpers.
# Listed so new code is guarded; remove an entry once its module is refactored.
KNOWN_VIOLATIONS = {
    "infrastructure/analyzers/llm_analyzer.py",
    "infrastructure/analyzers/llm_context_analyzer.py",
    "infrastructure/analyzers/rule_analyzer.py",
}


def imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


@pytest.mark.parametrize("layer", sorted(FORBIDDEN))
def test_layer_does_not_import_outer_layers(layer):
    violations = [
        f"{path.relative_to(APP)} imports {module}"
        for path in (APP / layer).rglob("*.py")
        if path.relative_to(APP).as_posix() not in KNOWN_VIOLATIONS
        for module in imported_modules(path)
        if module.startswith(FORBIDDEN[layer])
    ]
    assert violations == []


TRANSACTION = HttpTransaction.model_validate(
    {
        "request": {"method": "GET", "url": "http://lab.local/p?id=1"},
        "response": {"status_code": 200},
    }
)


def test_suite_parses_inputs_once_per_transaction(monkeypatch):
    calls = []
    original = context_module.extract_inputs

    def counting(transaction):
        calls.append(transaction)
        return original(transaction)

    monkeypatch.setattr(context_module, "extract_inputs", counting)
    build_family_suite().analyze(TRANSACTION)
    assert len(calls) == 1


def test_injection_features_are_shared_between_sql_and_nosql():
    context = TransactionContext(TRANSACTION)
    suite = build_family_suite(["sql_injection", "nosql_injection"])
    sql, nosql = suite.analyzers
    assert sql.extract(context) is nosql.extract(context)


def test_memo_computes_once_per_key():
    context = TransactionContext(TRANSACTION)
    calls = []
    for _ in range(3):
        context.memo("k", lambda: calls.append(1) or "v")
    assert calls == [1]
    assert TransactionContext(TRANSACTION).memo("k", lambda: "fresh") == "fresh"
