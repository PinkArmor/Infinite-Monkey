"""Retrieval quality per family: ``python -m app.rag.evaluate`` from ``backend/``.

Each labelled query names the chunk ids a good retriever should return. Two
kinds are measured: ``weakness`` queries are exactly what a family analyzer
sends at runtime (rule weakness names); ``question`` queries are a tester's
own words. Metrics: hit@1, hit@3 (an expected chunk in the top k) and MRR
(mean reciprocal rank of the first expected chunk within the top 5).
"""

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from app.infrastructure.vectorstore.bm25 import Bm25Index, knowledge_base_index

DEFAULT_QUERIES = (
    Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "rag_queries.json"
)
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
        """1-based rank of the first expected chunk, None if not in the list."""
        return next(
            (i + 1 for i, chunk in enumerate(self.ranked) if chunk in self.expected),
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


def load_queries(path: Path = DEFAULT_QUERIES) -> list[dict]:
    queries = json.loads(path.read_text(encoding="utf-8"))
    for item in queries:
        if not {"family", "kind", "query", "expected"} <= item.keys():
            raise ValueError(f"{path}: query entry needs family/kind/query/expected")
    return queries


def evaluate(
    queries: list[dict], index: Bm25Index | None = None
) -> dict[str, RetrievalSummary]:
    """Summaries keyed by family, plus ``all`` and ``kind:<kind>``."""
    index = index or knowledge_base_index()
    known = {chunk.id for chunk in index.chunks}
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


def render(summaries: dict[str, RetrievalSummary], verbose: bool) -> str:
    lines = [f"{'scope':<26}{'queries':>8}{'hit@1':>8}{'hit@3':>8}{'MRR':>7}"]
    order = sorted(k for k in summaries if ":" not in k and k != "all")
    order += sorted(k for k in summaries if k.startswith("kind:")) + ["all"]
    for key in order:
        s = summaries[key]
        lines.append(
            f"{key:<26}{len(s.results):>8}{s.hit_at(1):>8.2f}{s.hit_at(3):>8.2f}"
            f"{s.mrr:>7.2f}"
        )
    if verbose:
        for r in summaries["all"].results:
            if r.rank != 1:
                lines.append(
                    f"  rank={r.rank} [{r.family}] {r.query!r} -> top={r.ranked[:1]}"
                )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.rag.evaluate")
    parser.add_argument("--queries", type=Path, default=DEFAULT_QUERIES)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    print(render(evaluate(load_queries(args.queries)), args.verbose))
    return 0


if __name__ == "__main__":
    sys.exit(main())
