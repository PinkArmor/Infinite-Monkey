"""Command line: ``python -m app.evaluation`` from ``backend/``.

Runs the labelled fixtures through the family analyzers and prints a TP/FP/FN
table; ``--json`` writes the per-case results for the report.

Modes, to measure the effect of the LLM and of RAG on the same cases::

    python -m app.evaluation                                   # rule
    python -m app.evaluation --llm pkg.module:make_client      # rule + LLM
    python -m app.evaluation --llm pkg.module:make_client \\
                             --retriever pkg.module:make_retriever   # + RAG
    python -m app.evaluation --llm pkg.module:make_client --rag   # + bundled KB

A factory is a zero-argument callable returning an ``LLMClient``, a
``Retriever`` or a ``family -> Retriever`` callable.
"""

import argparse
import importlib
import json
import sys
from dataclasses import asdict
from pathlib import Path

from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.evaluation.cases import DEFAULT_CASES_DIR, load_cases
from app.evaluation.metrics import FamilySummary, evaluate
from app.infrastructure.analyzers.registry import build_family_analyzers
from app.infrastructure.vectorstore.bm25 import knowledge_base_retrievers


class CountingClient(LLMClient):
    """Counts model calls so the report can show LLM cost per mode."""

    def __init__(self, inner: LLMClient):
        self.inner = inner
        self.calls = 0

    def generate(self, prompt: str) -> str:
        self.calls += 1
        return self.inner.generate(prompt)


def load_factory(spec: str) -> object:
    """Resolve ``package.module:callable`` and call it with no arguments."""
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise SystemExit(
            f"Factory must look like package.module:callable, got {spec!r}"
        )
    return getattr(importlib.import_module(module_name), attr)()


def _fmt(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


def render(summaries: dict[str, FamilySummary], verbose: bool) -> str:
    lines = [
        f"{'family':<25}{'cases':>6}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>5}"
        f"{'err':>5}{'diag':>5}{'prec':>7}{'recall':>8}{'F1':>6}"
        f"{'avg ms':>9}{'max ms':>9}"
    ]
    for s in summaries.values():
        lines.append(
            f"{s.family:<25}{len(s.results):>6}{s.tp:>5}{s.fp:>5}{s.fn:>5}{s.tn:>5}"
            f"{s.errors:>5}{s.diagnostics:>5}{_fmt(s.precision):>7}{_fmt(s.recall):>8}{_fmt(s.f1):>6}"
            f"{s.avg_ms:>9.2f}{s.max_ms:>9.2f}"
        )
        if verbose:
            for r in s.results:
                if not r.passed:
                    lines.append(
                        f"  FAIL {r.case_id}: expected={sorted(r.expected)} "
                        f"predicted={sorted(r.predicted)} error={r.error}"
                    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.evaluation")
    parser.add_argument("--cases-dir", type=Path, default=DEFAULT_CASES_DIR)
    parser.add_argument("--family", action="append", help="limit to a family")
    parser.add_argument("--llm", metavar="MODULE:FACTORY", help="LLMClient factory")
    parser.add_argument(
        "--retriever",
        metavar="MODULE:FACTORY",
        help="factory returning a Retriever or a family -> Retriever callable",
    )
    parser.add_argument(
        "--rag",
        action="store_true",
        help="use the bundled knowledge base as retriever (needs --llm)",
    )
    parser.add_argument("--json", type=Path, help="write per-case results here")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    if (args.retriever or args.rag) and not args.llm:
        parser.error("--retriever/--rag requires --llm")
    if args.retriever and args.rag:
        parser.error("use either --retriever or --rag")

    cases = load_cases(args.cases_dir, args.family)
    if not cases:
        print(f"No test cases found under {args.cases_dir}")
        return 1

    client = CountingClient(load_factory(args.llm)) if args.llm else None  # type: ignore[arg-type]
    retriever = (
        knowledge_base_retrievers()
        if args.rag
        else load_factory(args.retriever)
        if args.retriever
        else None
    )
    if client and not isinstance(client.inner, LLMClient):
        parser.error("--llm factory must return an LLMClient")
    if retriever is not None and not (
        isinstance(retriever, Retriever) or callable(retriever)
    ):
        parser.error("--retriever factory must return a Retriever or a callable")
    mode = "rag" if retriever else "llm" if client else "rule"

    analyzers = build_family_analyzers(args.family, client, retriever)
    summaries = evaluate(cases, analyzers)
    print(f"mode: {mode}" + (f"  llm calls: {client.calls}" if client else ""))
    print(render(summaries, args.verbose))
    if args.json:
        payload = {
            "mode": mode,
            "llm_calls": client.calls if client else 0,
            "families": {
                name: [asdict(r) for r in s.results] for name, s in summaries.items()
            },
        }
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
