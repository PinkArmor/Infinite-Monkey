"""Parse handwritten AI-03 output against AI-02 fixture evidence; no LLM call."""

import argparse
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.parsers.xss_structured_output_parser import XssStructuredOutputParser
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder


def main() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--transaction",
        type=Path,
        default=backend_root / "tests/fixtures/injection_transaction.json",
    )
    parser.add_argument(
        "--result",
        type=Path,
        default=backend_root / "tests/fixtures/xss_analysis_result.json",
    )
    parser.add_argument("--input-index", type=int, default=0)
    args = parser.parse_args()

    try:
        transaction = HttpTransaction.model_validate_json(
            args.transaction.read_text(encoding="utf-8")
        )
        normalized = HttpNormalizer().normalize(transaction)
        features = InjectionFeatureExtractor().extract(normalized)
        analysis_input = XssAnalysisInputBuilder().build(
            transaction,
            normalized,
            features,
            input_index=args.input_index,
        )
        result = XssStructuredOutputParser().parse(
            args.result.read_text(encoding="utf-8"), analysis_input
        )
    except (OSError, ValueError):
        parser.exit(1, "Invalid fixture, selection, schema, or source grounding.\n")
    print(result.model_dump_json(indent=2))
    print("Schema and source grounding: PASS")


if __name__ == "__main__":
    main()
