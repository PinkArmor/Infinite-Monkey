"""Run one sanitized Academy transaction through the real local Qwen pipeline.

Run from backend/: python -m scripts.ai13_live_acceptance
Only safe counts and verdict labels are printed; the fixture stays in plan/.
"""

import json
from uuid import uuid4

from fastapi.testclient import TestClient

from app.domain.models.http_transaction import HttpTransaction
from app.features.candidate_selector import CandidateSelector
from app.features.evidence_selector import EvidenceSelector
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.main import build_analyzer, create_app
from app.services.http_normalizer import HttpNormalizer
from scripts.ai11_fixture_replay import load_fixture


def main() -> int:
    payload = load_fixture()
    transaction = HttpTransaction.model_validate(payload)
    normalized = HttpNormalizer().normalize(transaction)
    features = InjectionFeatureExtractor().extract(normalized)
    candidates = CandidateSelector().select(features)
    query_candidates = [
        item
        for item in candidates.kept
        if features.inputs[item.input_index].input.name == "search"
        and features.inputs[item.input_index].input.location == "query"
    ]
    if len(query_candidates) != 1:
        print("FAIL: sanitized fixture did not keep one search query candidate")
        return 1

    selection = EvidenceSelector().select(
        features.inputs[query_candidates[0].input_index], normalized.response_body
    )
    heading_first = bool(selection.selected) and (
        "search results for 'a'" in selection.selected[0].excerpt
    )
    job_id = str(uuid4())
    with TestClient(
        create_app(build_analyzer("llm")), raise_server_exceptions=False
    ) as client:
        response = client.post(
            "/api/v1/analyze",
            json=payload,
            headers={"X-Infinite-Monkey-Job-Id": job_id},
        )
    result = response.json()
    findings = result.get("findings", []) if isinstance(result, dict) else []
    evidence = findings[0].get("evidence", []) if len(findings) == 1 else []
    selected_excerpts = [item.excerpt for item in selection.selected]
    finding_excerpts = [
        item.get("description", "").split(": ", 1)[-1] for item in evidence
    ]
    query_only = all(
        "Input query:'search'" in item.get("description", "") for item in evidence
    )
    report = {
        "job_id": job_id,
        "http_status": response.status_code,
        "candidate_total": candidates.candidate_total,
        "candidate_kept": candidates.candidate_kept,
        "observed_occurrences": selection.observed_count,
        "selected_occurrences": selection.selected_count,
        "extractor_truncated": features.inputs[
            query_candidates[0].input_index
        ].truncated,
        "evidence_sampled": selection.evidence_sampled,
        "heading_first": heading_first,
        "finding_count": len(findings),
        "finding_evidence_count": len(evidence),
        "finding_matches_selected": finding_excerpts == selected_excerpts,
        "query_only": query_only,
        "weakness": findings[0].get("weakness") if len(findings) == 1 else None,
        "error_code": result.get("error", {}).get("code")
        if isinstance(result, dict)
        else None,
    }
    print(json.dumps(report, indent=2))
    accepted = (
        response.status_code == 200
        and len(findings) == 1
        and selection.selected_count <= 5
        and heading_first
        and finding_excerpts == selected_excerpts
        and query_only
    )
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
