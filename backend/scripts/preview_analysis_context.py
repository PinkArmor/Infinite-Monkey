"""Review deterministic observation/fingerprint JSON without calling Ollama.

Run from backend/ with a local HttpTransaction JSON fixture.
"""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.observation.context import build_analysis_context_preview


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, help="Local HttpTransaction JSON fixture")
    parser.add_argument(
        "--output", type=Path, help="Write preview JSON to a UTF-8 file"
    )
    args = parser.parse_args()
    transaction = HttpTransaction.model_validate_json(
        args.fixture.read_text(encoding="utf-8")
    )
    context = build_analysis_context_preview(transaction)
    output = json.dumps(asdict(context), ensure_ascii=False, indent=2)
    if args.output is None:
        print(output)
    else:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(args.output)


if __name__ == "__main__":
    main()
