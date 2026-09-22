import json
import time

import pytest
from fastapi.testclient import TestClient

from app.domain.interfaces.llm_client import LLMClient
from app.domain.models.http_transaction import HttpTransaction
from app.domain.models.xss_analysis_input import XssAnalysisInput
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.main import create_app
from app.parsers.grounding_reason import GroundingReason
from app.parsers.xss_structured_output_parser import (
    XssOutputGroundingError,
    XssStructuredOutputParser,
)
from app.services.analysis_trace import job_id_context, stage_event
from app.services.error_codes import error_code


@pytest.fixture
def source():
    return XssAnalysisInput.model_validate(
        {
            "method": "GET",
            "path": "/",
            "parameter": {
                "name": "q",
                "value": "monkey",
                "location": "query",
                "occurrence": 1,
            },
            "reflection": {
                "found": True,
                "truncated": False,
                "locations": [
                    {
                        "context": "HTML_ATTRIBUTE",
                        "offset": 14,
                        "length": 6,
                        "excerpt": '<input value="monkey">',
                    },
                    {
                        "context": "HTML_TEXT",
                        "offset": 40,
                        "length": 6,
                        "excerpt": "<p>monkey</p>",
                    },
                ],
            },
            "response": {"status": 200, "content_type": "text/html"},
            "warnings": [],
        }
    )


@pytest.fixture
def payload():
    return {
        "classification": "reflected_xss_candidate",
        "xss_type": "reflected",
        "parameter": "q",
        "context": "HTML_ATTRIBUTE",
        "confidence": 0.5,
        "evidence": ['<input value="monkey">'],
        "explanation": "Controlled test output.",
        "recommendation": "Review the captured context.",
    }


def test_legacy_grounding_exception_has_unspecified_reason():
    error = XssOutputGroundingError("legacy caller")
    assert error.reason_code.value == "UNSPECIFIED"
    assert str(error) == "legacy caller"
    assert isinstance(error, ValueError)


@pytest.mark.parametrize(
    ("change", "reflection_change", "reason"),
    [
        ({"parameter": "wrong"}, {}, "PARAMETER_MISMATCH"),
        ({"context": "URL"}, {}, "CONTEXT_MISMATCH"),
        ({"evidence": ["invented"]}, {}, "EVIDENCE_NOT_SELECTED"),
        (
            {"context": None, "evidence": []},
            {"found": False, "locations": []},
            "REFLECTION_REQUIRED",
        ),
        ({"xss_type": None}, {}, "XSS_TYPE_REQUIRED"),
        ({"parameter": None}, {}, "PARAMETER_REQUIRED"),
        ({"context": None}, {}, "UNKNOWN_CONTEXT_POLICY"),
        ({"evidence": []}, {}, "EVIDENCE_REQUIRED"),
        ({"evidence": ["<p>monkey</p>"]}, {}, "EVIDENCE_CONTEXT_MISMATCH"),
        ({}, {"truncated": True}, "TRUNCATION_POLICY"),
        (
            {"classification": "harmless_reflection"},
            {"observed_count": 3, "evidence_sampled": True},
            "SAMPLING_POLICY",
        ),
        (
            {
                "classification": "no_xss",
                "xss_type": None,
                "context": None,
                "evidence": [],
            },
            {},
            "NO_XSS_REFLECTION_CONFLICT",
        ),
        (
            {"classification": "no_xss", "context": None, "evidence": []},
            {"found": False, "locations": []},
            "NO_XSS_METADATA_CONFLICT",
        ),
    ],
)
def test_each_grounding_rejection_has_an_explicit_safe_reason(
    source, payload, change, reflection_change, reason
):
    data = source.model_dump(mode="json")
    data["reflection"].update(reflection_change)
    source = XssAnalysisInput.model_validate(data)
    with pytest.raises(XssOutputGroundingError) as caught:
        XssStructuredOutputParser().parse(json.dumps(payload | change), source)
    assert isinstance(caught.value.reason_code, GroundingReason)
    assert caught.value.reason_code.value == reason
    assert caught.value.reason_code is not GroundingReason.UNSPECIFIED
    assert error_code(caught.value) == "OUTPUT_GROUNDING_FAILED"


def test_api_logs_safe_grounding_reason_without_changing_public_error(caplog, payload):
    class FakeModel(LLMClient):
        def generate(self, prompt):
            return json.dumps(
                payload
                | {
                    "evidence": ["PRIVATE_FAKE_CITATION"],
                    "explanation": "PRIVATE_MODEL_OUTPUT",
                }
            )

    transaction = {
        "request": {
            "method": "GET",
            "url": "http://lab.local/?q=PRIVATE_QUERY",
            "headers": {"Cookie": "session=PRIVATE_COOKIE"},
            "body": "PRIVATE_REQUEST_BODY",
        },
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": '<input value="PRIVATE_QUERY"><p>PRIVATE_RESPONSE_BODY</p>',
        },
    }
    caplog.set_level("INFO", logger="uvicorn.error")
    job_id = "4fc83d64-857a-496e-9dd6-a784735d24b3"
    with TestClient(create_app(LLMAnalyzer(FakeModel()))) as client:
        response = client.post(
            "/api/v1/analyze",
            json=transaction,
            headers={"X-Infinite-Monkey-Job-Id": job_id},
        )
    assert response.status_code == 500
    assert response.json() == {
        "status": "error",
        "error": {
            "code": "OUTPUT_GROUNDING_FAILED",
            "message": "Analysis could not complete.",
        },
    }
    events = [r.message for r in caplog.records if "stage=grounding" in r.message]
    assert len(events) == 1
    assert f"job_id={job_id}" in events[0]
    assert "status=failed" in events[0]
    assert "error_code=OUTPUT_GROUNDING_FAILED" in events[0]
    assert "reason_code=EVIDENCE_NOT_SELECTED" in events[0]
    assert "PRIVATE_" not in caplog.text + response.text
    assert "reason_code" not in response.text


@pytest.mark.parametrize(
    ("change", "reflection_change", "reason"),
    [
        (
            {"parameter": "wrong", "context": "URL", "evidence": ["invented"]},
            {"truncated": True},
            "PARAMETER_MISMATCH",
        ),
        ({"context": "UNKNOWN"}, {}, "CONTEXT_MISMATCH"),
        ({"evidence": ["invented"]}, {"truncated": True}, "EVIDENCE_NOT_SELECTED"),
        (
            {"classification": "harmless_reflection"},
            {"truncated": True, "observed_count": 3, "evidence_sampled": True},
            "TRUNCATION_POLICY",
        ),
    ],
)
def test_first_failure_reason_preserves_existing_check_order(
    source, payload, change, reflection_change, reason
):
    data = source.model_dump(mode="json")
    data["reflection"].update(reflection_change)
    with pytest.raises(XssOutputGroundingError) as caught:
        XssStructuredOutputParser().parse(
            json.dumps(payload | change), XssAnalysisInput.model_validate(data)
        )
    assert caught.value.reason_code.value == reason


def test_observed_unknown_context_has_policy_reason(source, payload):
    data = source.model_dump(mode="json")
    for location in data["reflection"]["locations"]:
        location["context"] = "UNKNOWN"
    with pytest.raises(XssOutputGroundingError) as caught:
        XssStructuredOutputParser().parse(
            json.dumps(payload | {"context": "UNKNOWN"}),
            XssAnalysisInput.model_validate(data),
        )
    assert caught.value.reason_code is GroundingReason.UNKNOWN_CONTEXT_POLICY


@pytest.mark.parametrize("reason", ["PRIVATE_RAW_VALUE", "EVIDENCE_NOT_SELECTED", None])
def test_stage_log_does_not_serialize_untyped_reason(caplog, reason):
    caplog.set_level("INFO", logger="uvicorn.error")
    token = job_id_context.set("4fc83d64-857a-496e-9dd6-a784735d24b3")
    try:
        stage_event(
            "grounding",
            "failed",
            time.perf_counter(),
            error_code="OUTPUT_GROUNDING_FAILED",
            reason_code=reason,
        )
    finally:
        job_id_context.reset(token)
    assert "stage=grounding" in caplog.text
    assert "reason_code=" not in caplog.text
    assert "PRIVATE_RAW_VALUE" not in caplog.text


def test_legacy_exception_log_omits_message_and_marks_gap(caplog, payload):
    class FakeModel(LLMClient):
        def generate(self, prompt):
            return json.dumps(payload)

    class LegacyParser(XssStructuredOutputParser):
        def parse(self, raw_response, analysis_input):
            raise XssOutputGroundingError("PRIVATE_EXCEPTION_MESSAGE")

    caplog.set_level("INFO", logger="uvicorn.error")
    transaction = {
        "request": {"method": "GET", "url": "http://lab.local/?q=monkey"},
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "body": "<p>monkey</p>",
        },
    }
    analyzer = LLMAnalyzer(FakeModel(), output_parser=LegacyParser())
    with TestClient(create_app(analyzer)) as client:
        response = client.post("/api/v1/analyze", json=transaction)
    assert response.status_code == 500
    assert "reason_code=UNSPECIFIED" in caplog.text
    assert "PRIVATE_EXCEPTION_MESSAGE" not in caplog.text + response.text


def test_observer_reads_reason_for_failed_input_and_preserves_abort(payload):
    class FakeModel(LLMClient):
        def __init__(self):
            self.calls = 0

        def generate(self, prompt):
            self.calls += 1
            return json.dumps(
                payload
                | {
                    "classification": "insufficient_evidence",
                    "parameter": None,
                    "context": None,
                    "evidence": [] if self.calls == 1 else ["invented citation"],
                }
            )

    class SafeObserver(XssStructuredOutputParser):
        def __init__(self):
            self.delegate = XssStructuredOutputParser()
            self.observations = []
            self.failure_identity = None

        def parse(self, raw_response, analysis_input):
            try:
                result = self.delegate.parse(raw_response, analysis_input)
            except XssOutputGroundingError as exc:
                # Test-only observer: keep safe metadata, never raw output/exception.
                self.observations.append(
                    (analysis_input.parameter.name, "failed", exc.reason_code)
                )
                self.failure_identity = id(exc)
                raise
            self.observations.append(
                (analysis_input.parameter.name, "completed", result.classification)
            )
            return result

    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "http://lab.local/?a=MARKER_A&b=MARKER_B&c=MARKER_C",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<p>MARKER_A</p><p>MARKER_B</p><p>MARKER_C</p>",
            },
        }
    )
    model = FakeModel()
    observer = SafeObserver()
    analyzer = LLMAnalyzer(model, output_parser=observer)
    with pytest.raises(XssOutputGroundingError) as caught:
        analyzer.analyze(transaction)
    assert id(caught.value) == observer.failure_identity
    assert model.calls == 2
    assert observer.observations == [
        ("a", "completed", "insufficient_evidence"),
        ("b", "failed", GroundingReason.EVIDENCE_NOT_SELECTED),
    ]
    # Input c was selected but never called: no fabricated failure or reason.
