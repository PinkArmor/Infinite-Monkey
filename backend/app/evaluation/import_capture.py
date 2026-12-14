"""Import one saved, decoded HTTP request/response pair without sending traffic."""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from app.domain.models.http_transaction import HttpTransaction
from app.evaluation.cases import TestCase
from app.infrastructure.analyzers.registry import FAMILY_ANALYZERS

MAX_MESSAGE_BYTES = 2_000_000


def read_message(path: Path) -> str:
    if path.stat().st_size > MAX_MESSAGE_BYTES:
        raise ValueError("HTTP message exceeds 2 MB")
    return path.read_text(encoding="utf-8-sig")


def parse_message(text: str) -> tuple[str, list[dict[str, str]], str]:
    text = text.replace("\r\n", "\n")
    head, separator, body = text.partition("\n\n")
    if not separator:
        raise ValueError("HTTP message needs a blank line after its headers")
    start, *lines = head.split("\n")
    headers = []
    for line in lines:
        name, colon, value = line.partition(":")
        if not colon or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError("Invalid or folded HTTP header; export decoded messages")
        headers.append({"name": name, "value": value.strip()})
    lower = {h["name"].lower(): h["value"].lower() for h in headers}
    if lower.get("content-encoding", "identity") not in {"", "identity"}:
        raise ValueError("Export a decoded response and remove Content-Encoding")
    if "transfer-encoding" in lower:
        raise ValueError("Export dechunked messages and remove Transfer-Encoding")
    return start, headers, body


def transaction_from_raw(url: str, request: str, response: str) -> HttpTransaction:
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.fragment
    ):
        raise ValueError("--url must be the actual HTTP(S) target, without credentials")
    start, req_headers, req_body = parse_message(request)
    match = re.fullmatch(r"([A-Z]+) (\S+) HTTP/(?:1\.[01]|2(?:\.0)?)", start)
    if not match:
        raise ValueError("Invalid request line")
    method, target = match.groups()
    expected_target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    if target not in {expected_target, url}:
        raise ValueError("--url path/query must match the request target")
    status, res_headers, res_body = parse_message(response)
    status_match = re.fullmatch(
        r"HTTP/(?:1\.[01]|2(?:\.0)?) ([1-5][0-9]{2})(?: .*)?", status
    )
    if not status_match:
        raise ValueError("Invalid response status line")
    return HttpTransaction.model_validate(
        {
            "request": {
                "method": method,
                "url": url,
                "header_entries": req_headers,
                "headers": {h["name"]: h["value"] for h in req_headers},
                "body": req_body or None,
            },
            "response": {
                "status_code": int(status_match[1]),
                "header_entries": res_headers,
                "headers": {h["name"]: h["value"] for h in res_headers},
                "body": res_body or None,
            },
        }
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.evaluation.import_capture")
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--response", type=Path, required=True)
    parser.add_argument(
        "--url", required=True, help="actual destination, not poisoned Host"
    )
    parser.add_argument("--id", required=True)
    parser.add_argument("--family", choices=sorted(FAMILY_ANALYZERS), required=True)
    parser.add_argument("--label", choices=("vulnerable", "benign"), required=True)
    parser.add_argument("--expected", action="append", default=[])
    parser.add_argument("--reference", required=True)
    parser.add_argument("--description", required=True)
    parser.add_argument(
        "--dataset",
        choices=("regression", "lab_capture", "juice_shop"),
        default="regression",
    )
    parser.add_argument("--captured-at", help="actual capture time, including timezone")
    parser.add_argument("--collected-by", default="")
    parser.add_argument("--response-time-ms", type=int)
    parser.add_argument(
        "--replacements", type=Path, help="private JSON map: real value -> dummy"
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.out.exists():
            raise ValueError("Output already exists; choose a new case filename")
        if args.out.parent.name != args.family or args.out.suffix != ".json":
            raise ValueError("Output must be <family>/<id>.json")
        if set(args.expected) - FAMILY_ANALYZERS[args.family].weaknesses:
            raise ValueError("Expected weaknesses must belong to the selected family")
        request, response = read_message(args.request), read_message(args.response)
        url = args.url
        if args.replacements:
            replacements = json.loads(args.replacements.read_text(encoding="utf-8"))
            if not isinstance(replacements, dict) or not all(
                isinstance(k, str) and k and isinstance(v, str)
                for k, v in replacements.items()
            ):
                raise ValueError("Replacements must be a nonempty-string-to-string map")
            # Simultaneous replacement avoids rewriting a dummy that happens to
            # match another secret. Identical secrets stay identical in all fields.
            if replacements:
                pattern = re.compile(
                    "|".join(
                        re.escape(k)
                        for k in sorted(replacements, key=len, reverse=True)
                    )
                )
                url, request, response = [
                    pattern.sub(lambda m: replacements[m[0]], text)
                    for text in (url, request, response)
                ]
        transaction = transaction_from_raw(url, request, response)
        transaction.response.response_time_ms = args.response_time_ms
        if args.response_time_ms is not None and args.response_time_ms < 0:
            raise ValueError("Response time must be nonnegative")
        case = TestCase.model_validate(
            {
                "id": args.id,
                "family": args.family,
                "label": args.label,
                "expected": args.expected,
                "reference": args.reference,
                "description": args.description,
                "dataset": args.dataset,
                "captured_at": args.captured_at,
                "collected_by": args.collected_by,
                "transaction": transaction,
            }
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as destination:
            destination.write(case.model_dump_json(indent=2))
    except (OSError, ValueError) as error:
        # Validation exceptions can contain raw inputs, so never print them.
        parser.exit(
            2,
            f"Import failed ({type(error).__name__}); "
            "check input, metadata and output path.\n",
        )
    print(f"Imported {case.id} as {case.dataset}; review redaction before committing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
