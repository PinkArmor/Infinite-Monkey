"""Retrieval quality of the five-family knowledge base.

Run ``python -m app.rag.evaluate`` from ``backend/``. Three measurements are reported
separately, because they answer different questions:

- ``queries``: labelled text queries (``tests/fixtures/rag_queries.json``). A
  ``weakness`` query is a weakness name exactly as a rule emits it; a ``question``
  query is a tester's own words.
- ``cases``: every vulnerable test-case fixture of the five families. The query is the
  one the family analyzer builds from the transaction at run time, and the expected
  notes are those whose front matter lists a weakness the case is labelled with.
- ``gate``: out-of-scope transactions (``tests/fixtures/rag_out_of_scope.json``), such
  as a static file or a health check. They pass when the family analyzer does not ask
  the knowledge base at all.

A ranked chunk counts as a hit when it belongs to an expected note. Metrics: hit@1,
hit@3, hit@5 and MRR (mean reciprocal rank of the first hit within the top 5).
"""

import argparse
import hashlib
import importlib.metadata
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.evaluation.cases import DEFAULT_CASES_DIR, load_cases
from app.infrastructure.analyzers.common.context import TransactionContext
from app.infrastructure.analyzers.registry import build_family_analyzers
from app.rag.bm25 import Bm25Index, configured_index, knowledge_base_index
from app.rag.scope import RAG_FAMILIES

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"
DEFAULT_QUERIES = FIXTURES / "rag_queries.json"
DEFAULT_OUT_OF_SCOPE = FIXTURES / "rag_out_of_scope.json"
SEARCH_DEPTH = 5


@dataclass
class QueryResult:
    family: str
    kind: str
    query: str
    expected: list[str]
    ranked: list[str]

    @property
    def rank(self) -> int | None:
        """1-based rank of the first chunk of an expected note, None if absent."""
        return next(
            (
                i + 1
                for i, chunk in enumerate(self.ranked)
                if chunk in self.expected or chunk.split("#", 1)[0] in self.expected
            ),
            None,
        )


@dataclass
class RetrievalSummary:
    results: list[QueryResult] = field(default_factory=list)

    def hit_at(self, k: int) -> float:
        hits = [r.rank is not None and r.rank <= k for r in self.results]
        return sum(hits) / len(hits) if hits else 0.0

    @property
    def mrr(self) -> float:
        ranks = [1 / r.rank if r.rank else 0.0 for r in self.results]
        return sum(ranks) / len(ranks) if ranks else 0.0

    def metrics(self) -> dict[str, float | int]:
        return {
            "queries": len(self.results),
            "hit_at_1": self.hit_at(1),
            "hit_at_3": self.hit_at(3),
            "hit_at_5": self.hit_at(5),
            "mrr": self.mrr,
        }


@dataclass
class GateResult:
    """One out-of-scope transaction against one family: retrieval must not run."""

    family: str
    case: str
    retrieved: bool


def load_queries(path: Path = DEFAULT_QUERIES) -> list[dict]:
    queries = json.loads(path.read_text(encoding="utf-8"))
    for item in queries:
        if not {"family", "kind", "query", "expected"} <= item.keys():
            raise ValueError(f"{path}: query entry needs family/kind/query/expected")
    return queries


def evaluate(
    queries: list[dict], index: Bm25Index | None = None
) -> dict[str, RetrievalSummary]:
    """Summaries keyed by family, plus ``all`` and ``kind:<kind>``.

    ``expected`` holds note ids (``mfa/code-in-url``) or chunk ids.
    """
    index = index or knowledge_base_index()
    known = {chunk.id for chunk in index.chunks} | {c.note for c in index.chunks}
    summaries: dict[str, RetrievalSummary] = defaultdict(RetrievalSummary)
    for item in queries:
        unknown = set(item["expected"]) - known
        if unknown:
            raise ValueError(f"unknown expected chunk ids: {sorted(unknown)}")
        hits = index.search(item["query"], SEARCH_DEPTH, item["family"])
        result = QueryResult(
            item["family"],
            item["kind"],
            item["query"],
            item["expected"],
            [hit.chunk.id for hit in hits],
        )
        for key in (item["family"], f"kind:{item['kind']}", "all"):
            summaries[key].results.append(result)
    return dict(summaries)


def case_queries(
    index: Bm25Index | None = None, cases_dir: Path = DEFAULT_CASES_DIR
) -> list[dict]:
    """One query per vulnerable fixture, built the way the analyzer builds it."""
    index = index or knowledge_base_index()
    notes: dict[tuple[str, str], set[str]] = defaultdict(set)
    for chunk in index.chunks:
        for weakness in chunk.weaknesses:
            notes[(chunk.family, weakness)].add(chunk.note)
    analyzers = build_family_analyzers(sorted(RAG_FAMILIES))
    queries = []
    for case in load_cases(cases_dir, sorted(RAG_FAMILIES)):
        if case.label != "vulnerable":
            continue
        expected = sorted(
            set().union(*(notes[(case.family, name)] for name in case.expected))
        )
        if not expected:
            raise ValueError(f"{case.id}: no note covers {case.expected}")
        analyzer = analyzers[case.family]
        features = analyzer.extract(TransactionContext(case.transaction))
        # A transaction the analyzer does not find relevant is never looked up, so
        # the case counts as a miss with an empty ranking.
        query = (
            analyzer.rag_query(features, analyzer.rule_findings(features))
            if analyzer.is_relevant(features)
            else ""
        )
        queries.append(
            {
                "family": case.family,
                "kind": case.dataset,
                "query": query,
                "expected": expected,
                "case": case.id,
            }
        )
    return queries


def evaluate_gate(path: Path = DEFAULT_OUT_OF_SCOPE) -> list[GateResult]:
    """Whether each family leaves each out-of-scope transaction alone."""
    analyzers = build_family_analyzers(sorted(RAG_FAMILIES))
    results = []
    for item in json.loads(path.read_text(encoding="utf-8")):
        context = TransactionContext(
            HttpTransaction.model_validate(item["transaction"])
        )
        for family, analyzer in analyzers.items():
            relevant = analyzer.is_relevant(analyzer.extract(context))
            results.append(GateResult(family, item["id"], relevant))
    return results


def render(
    summaries: dict[str, RetrievalSummary], verbose: bool, title: str = "queries"
) -> str:
    lines = [
        f"{title:<28}{'n':>5}{'hit@1':>8}{'hit@3':>8}{'hit@5':>8}{'MRR':>7}",
    ]
    order = sorted(k for k in summaries if ":" not in k and k != "all")
    order += sorted(k for k in summaries if k.startswith("kind:")) + ["all"]
    for key in order:
        s = summaries[key]
        lines.append(
            f"{key:<28}{len(s.results):>5}{s.hit_at(1):>8.3f}{s.hit_at(3):>8.3f}"
            f"{s.hit_at(5):>8.3f}{s.mrr:>7.3f}"
        )
    if verbose:
        for r in summaries["all"].results:
            if r.rank != 1:
                lines.append(
                    f"  rank={r.rank} [{r.family}] {r.query!r} -> top={r.ranked[:1]}"
                )
    return "\n".join(lines)


def render_gate(results: list[GateResult]) -> str:
    lines = [f"{'gate (out of scope)':<28}{'n':>5}{'no retrieval':>14}"]
    for family in sorted({r.family for r in results}) + ["all"]:
        rows = [r for r in results if family in {"all", r.family}]
        lines.append(
            f"{family:<28}{len(rows):>5}{sum(not r.retrieved for r in rows):>14}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.rag.evaluate")
    parser.add_argument("--queries", type=Path, default=DEFAULT_QUERIES)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument(
        "--backend", choices=("bm25", "dense", "hybrid"), default="bm25"
    )
    parser.add_argument("--json", type=Path, help="save retrieval metrics and rankings")
    args = parser.parse_args(argv)
    if args.json and args.json.exists():
        parser.error("Result file already exists; choose a new --json path")
    queries = load_queries(args.queries)
    index = configured_index(args.backend)
    summaries = evaluate(queries, index)
    cases = case_queries(index)
    case_summaries = evaluate(cases, index)
    gate = evaluate_gate()
    print(f"retriever: {args.backend}; {len(index.chunks)} chunks")
    print(render(summaries, args.verbose))
    print()
    print(render(case_summaries, args.verbose, "cases (run-time query)"))
    print()
    print(render_gate(gate))
    if args.json:

        def fingerprint(value):
            return hashlib.sha256(
                json.dumps(value, sort_keys=True).encode()
            ).hexdigest()

        payload = {
            "backend": args.backend,
            "queries_sha256": fingerprint(queries),
            "corpus_sha256": fingerprint([asdict(c) for c in index.chunks]),
            "metrics": {name: s.metrics() for name, s in summaries.items()},
            "rankings": [asdict(r) for r in summaries["all"].results],
            "case_metrics": {name: s.metrics() for name, s in case_summaries.items()},
            "case_rankings": [
                {"case": item["case"], **asdict(result)}
                for item, result in zip(cases, case_summaries["all"].results)
            ],
            "gate": [asdict(result) for result in gate],
        }
        if args.backend != "bm25":
            from app.rag.dense import MODEL

            payload["embedding_model"] = MODEL
            payload["packages"] = {
                name: importlib.metadata.version(name)
                for name in ("fastembed", "faiss-cpu", "onnxruntime")
            }
        with args.json.open("x", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
