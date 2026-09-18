"""Replay a manually sanitized Academy transaction twice through local backend.

Run from backend/: python -m scripts.ai11_fixture_replay
The script never stores the transaction in its report. Check matching backend stage
logs for a successful llm_call, output_parse, grounding and analysis_complete.
"""

import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

import httpx

from app.domain.models.http_transaction import HttpTransaction

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "plan" / "ai_11" / "academy_search_a.transaction.json"
META = ROOT / "plan" / "ai_11" / "academy_search_a.meta.md"
ENDPOINT = "http://127.0.0.1:8000/api/v1/analyze"
CLASSIFICATIONS = {
    "Potential Reflected XSS": "reflected_xss_candidate",
    "Reflected Input Assessed as Harmless (Unverified)": "harmless_reflection",
    "Reflected XSS Analysis Inconclusive": "insufficient_evidence",
    "No Reflected XSS Evidence Observed": "no_xss",
}


def load_fixture() -> dict:
    if not FIXTURE.is_file() or not META.is_file():
        raise ValueError("AI-11 sanitized fixture and metadata are not present")
    if not re.search(
        r"(?im)^sanitized\s*=\s*true\s*$", META.read_text(encoding="utf-8")
    ):
        raise ValueError("AI-11 metadata must explicitly confirm sanitization")
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    transaction = HttpTransaction.model_validate(payload)
    selected = parse_qsl(
        urlsplit(transaction.request.url).query, keep_blank_values=True
    )
    if transaction.request.method != "GET" or ("search", "a") not in selected:
        raise ValueError("AI-11 fixture must be the agreed Academy search=a case")
    return payload


def replay(payload: dict, client: httpx.Client) -> list[dict]:
    runs = []
    for number in (2, 3):  # Run 1 is the manual live Burp submission.
        job_id = str(uuid4())
        response = client.post(
            ENDPOINT,
            json=payload,
            headers={"X-Infinite-Monkey-Job-Id": job_id},
        )
        try:
            result = response.json()
        except ValueError:
            result = {}
        findings = result.get("findings") if isinstance(result, dict) else None
        error = result.get("error") if isinstance(result, dict) else None
        runs.append(
            {
                "run": number,
                "job_id": job_id,
                "http_status": response.status_code,
                "finding_count": len(findings) if isinstance(findings, list) else None,
                "classifications": [
                    CLASSIFICATIONS.get(f.get("weakness"), "unknown")
                    for f in findings
                    if isinstance(f, dict)
                ]
                if isinstance(findings, list)
                else None,
                "error_code": error.get("code") if isinstance(error, dict) else None,
            }
        )
        if response.status_code != 200 or not isinstance(findings, list):
            break  # No silent retry after a failed run.
    return runs


def main() -> int:
    try:
        payload = load_fixture()
        with httpx.Client(timeout=150, trust_env=False) as client:
            runs = replay(payload, client)
    except ValueError:
        print("AI-11 fixture is missing, unreviewed, or not the agreed search=a case.")
        return 1
    except (OSError, httpx.RequestError) as exc:
        print(f"AI-11 replay could not connect/read: {type(exc).__name__}")
        return 1
    print(json.dumps(runs, indent=2))
    print(
        "HTTP replay only; Gate A is UNVERIFIED until matching "
        "Qwen/parser/grounding logs and Burp live run pass."
    )
    return 0 if len(runs) == 2 and all(r["http_status"] == 200 for r in runs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
