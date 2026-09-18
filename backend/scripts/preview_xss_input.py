"""Print the selected evidence JSON. No LLM, network or server is involved."""

import argparse
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.services.http_normalizer import HttpNormalizer
from app.services.xss_analysis_input_builder import XssAnalysisInputBuilder


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixture",
        type=Path,
        default=Path(__file__).resolve().parents[1]
        / "tests/fixtures/injection_transaction.json",
    )
    parser.add_argument("--input-index", type=int, default=0)
    args = parser.parse_args()
    try:
        transaction = HttpTransaction.model_validate_json(
            args.fixture.read_text(encoding="utf-8")
        )
        normalized = HttpNormalizer().normalize(transaction)
        features = InjectionFeatureExtractor().extract(normalized)
        xss_input = XssAnalysisInputBuilder().build(
            transaction,
            normalized,
            features,
            input_index=args.input_index,
        )
    except (OSError, ValueError):
        parser.exit(1, "Invalid fixture, input index or inconsistent evidence.\n")
    print(xss_input.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
