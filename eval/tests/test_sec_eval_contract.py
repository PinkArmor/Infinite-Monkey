"""SEC-EVAL-1.0 identity, lock, and observation regression tests."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from eval.common.schemas.models import DatasetManifest, HttpRequest, RunManifest
from eval.common.validators.dataset import (
    NORMALIZER_ID,
    lock_dataset,
    normalizer_digest,
    validate_dataset,
    validate_family_separation,
)
from eval.common.validators.result import validate_result_links
from eval.xss.schemas.models import XssCase, XssCaseResult, XssInputResult

NOW = "2026-09-22T00:00:00Z"


def write_json(path: Path, data: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_revision(tmp_path: Path):
    root = tmp_path
    revision = root / "eval/xss/main/revisions/1"
    rubric_path = "eval/xss/rubric/v1.md"
    rubric = root / rubric_path
    rubric.parent.mkdir(parents=True)
    rubric.write_text("# rubric\n", encoding="utf-8")
    case = {
        "schema_version": "SEC-EVAL-1.0",
        "case_id": "xss-main-001",
        "domain": "injection",
        "task": "reflected_xss",
        "dataset_split": "main",
        "scenario_family_id": "simple-search-reflection",
        "source": {"source_id": "local-search", "acquisition": "synthetic"},
        "sanitization": {"status": "not_applicable"},
        "created_at": NOW,
        "transaction": {
            "request": {"method": "GET", "url": "http://local.test/?q=monkey"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<h1>monkey</h1>",
            },
        },
    }
    fixture_hash = write_json(revision / "cases/xss-main-001.json", case)
    gt = {
        "schema_version": "SEC-EVAL-1.0",
        "case_id": "xss-main-001",
        "dataset_split": "main",
        "fixture_sha256": fixture_hash,
        "rubric_version": "XSS-RUBRIC-1.0",
        "annotation_protocol": "ai_assisted_human_review",
        "review_status": "fully_reviewed",
        "prepared_by": "assistant-draft",
        "ai_assistance": True,
        "annotations": [
            {
                "input_index": 0,
                "reflection_form": "literal",
                "label_status": "labeled",
                "final_label": "harmless_reflection",
                "reason": "Saved HTML text only",
                "expected_context": "HTML_TEXT",
                "spans": [
                    {
                        "offset": 4,
                        "length": 6,
                        "expected_context": "HTML_TEXT",
                        "provenance": "TRUE_REFLECTION",
                    }
                ],
                "review": {
                    "status": "reviewed",
                    "decision": "accepted",
                    "reviewer_id": "maintainer",
                    "reviewer_type": "human",
                    "reviewed_at": NOW,
                },
            }
        ],
    }
    write_json(revision / "ground_truth/xss-main-001.json", gt)
    manifest = {
        "schema_version": "SEC-EVAL-1.0",
        "dataset_id": "xss-main",
        "dataset_revision": 1,
        "parent_revision": None,
        "revision_reason": "Initial dataset",
        "created_at": NOW,
        "domain": "injection",
        "task": "reflected_xss",
        "dataset_split": "main",
        "rubric_version": "XSS-RUBRIC-1.0",
        "rubric_path": rubric_path,
        "annotation_protocol": "ai_assisted_human_review",
        "normalizer_id": NORMALIZER_ID,
        "normalizer_digest": normalizer_digest(),
        "cases": [
            {
                "case_id": "xss-main-001",
                "case_path": "cases/xss-main-001.json",
                "ground_truth_path": "ground_truth/xss-main-001.json",
                "fixture_sha256": fixture_hash,
            }
        ],
    }
    write_json(revision / "manifest.json", manifest)
    catalog = root / "catalog.json"
    write_json(
        catalog,
        {
            "schema_version": "SEC-EVAL-1.0",
            "sources": [
                {"source_id": "unused", "title": "Future source"},
                {"source_id": "local-search", "title": "Local search fixture"},
            ],
        },
    )
    return root, revision, catalog


def test_http_header_presence_round_trips():
    absent = HttpRequest.model_validate({"method": "GET", "url": "/"})
    null = HttpRequest.model_validate(
        {"method": "GET", "url": "/", "header_entries": None}
    )
    empty = HttpRequest.model_validate(
        {"method": "GET", "url": "/", "header_entries": []}
    )
    assert "header_entries" not in absent.model_dump(exclude_unset=True)
    assert null.model_dump(exclude_unset=True)["header_entries"] is None
    assert empty.model_dump(exclude_unset=True)["header_entries"] == []
    duplicated = HttpRequest.model_validate(
        {
            "method": "GET",
            "url": "/",
            "headers": {"X-Test": "lossy"},
            "header_entries": [
                {"name": "X-Test", "value": "first"},
                {"name": "X-Test", "value": "second"},
            ],
        }
    )
    assert [
        item["value"]
        for item in duplicated.model_dump(exclude_unset=True)["header_entries"]
    ] == ["first", "second"]


def test_lock_is_exact_and_cannot_be_overwritten(tmp_path):
    root, revision, catalog = make_revision(tmp_path)
    before = validate_dataset(revision, root, catalog_path=catalog)
    assert before.valid, before.errors
    assert not (revision / "source_snapshot.json").exists()
    report = lock_dataset(revision, root, catalog)
    assert report.valid, report.errors
    snapshot = json.loads((revision / "source_snapshot.json").read_text("utf-8"))
    assert [s["source_id"] for s in snapshot["sources"]] == ["local-search"]
    with pytest.raises(FileExistsError):
        lock_dataset(revision, root, catalog)
    # Global catalog growth does not change locked provenance.
    write_json(catalog, {"schema_version": "SEC-EVAL-1.0", "sources": []})
    assert validate_dataset(revision, root, require_locked=True).valid
    (revision / "cases/xss-main-001.json").write_bytes(
        (revision / "cases/xss-main-001.json").read_bytes() + b" "
    )
    assert not validate_dataset(revision, root, require_locked=True).valid


def test_orphan_and_incomplete_review_block_lock(tmp_path):
    root, revision, catalog = make_revision(tmp_path)
    write_json(revision / "cases/stray.json", {"hello": "world"})
    assert any(
        "Orphan" in error
        for error in validate_dataset(revision, root, catalog_path=catalog).errors
    )
    (revision / "cases/stray.json").unlink()
    gt_path = revision / "ground_truth/xss-main-001.json"
    gt = json.loads(gt_path.read_text("utf-8"))
    gt["annotations"][0]["review"] = {"status": "pending"}
    gt["review_status"] = "pending"
    write_json(gt_path, gt)
    with pytest.raises(ValueError, match="Human review incomplete"):
        lock_dataset(revision, root, catalog)
    assert not (revision / "dataset.lock.json").exists()


def test_result_rejects_expected_fields_and_invalid_execution():
    with pytest.raises(ValidationError):
        XssInputResult.model_validate(
            {
                "input_index": 0,
                "candidate_selected": False,
                "model_called": False,
                "execution_status": "not_selected",
                "valid_output": False,
                "extractor_truncated": False,
                "evidence_sampled": False,
                "expected_classification": "harmless_reflection",
            }
        )

    grounding = {
        "input_index": 0,
        "candidate_selected": True,
        "selection_rank": 1,
        "model_called": True,
        "execution_status": "failed",
        "valid_output": False,
        "error_code": "OUTPUT_GROUNDING_FAILED",
        "grounding_reason_code": "UNSPECIFIED",
        "extractor_truncated": False,
        "evidence_sampled": False,
    }
    assert XssInputResult.model_validate(grounding).grounding_reason_code == (
        "UNSPECIFIED"
    )
    with pytest.raises(ValidationError):
        XssInputResult.model_validate({**grounding, "error_code": "MODEL_TIMEOUT"})
    with pytest.raises(ValidationError):
        XssInputResult.model_validate(
            {
                "input_index": 0,
                "candidate_selected": True,
                "selection_rank": 1,
                "model_called": False,
                "execution_status": "completed",
                "valid_output": True,
                "extractor_truncated": False,
                "evidence_sampled": False,
            }
        )


def test_family_collision_is_cross_split(tmp_path):
    root, revision, _ = make_revision(tmp_path)
    main = XssCase.model_validate_json(
        (revision / "cases/xss-main-001.json").read_bytes()
    )
    peer = main.model_copy(update={"dataset_split": "prompt_example"})
    assert validate_family_separation([main, peer]) == [
        "Scenario family crosses main split: simple-search-reflection"
    ]


def test_family_collision_in_peer_revision_blocks_lock(tmp_path):
    root, revision, catalog = make_revision(tmp_path)
    peer_revision = root / "eval/xss/prompt_example/revisions/1"
    peer_case = json.loads((revision / "cases/xss-main-001.json").read_text("utf-8"))
    peer_case["dataset_split"] = "prompt_example"
    peer_case["case_id"] = "prompt-example-001"
    write_json(peer_revision / "cases/prompt-example-001.json", peer_case)
    peer_manifest = json.loads((revision / "manifest.json").read_text("utf-8"))
    peer_manifest["dataset_id"] = "xss-prompt-examples"
    peer_manifest["dataset_split"] = "prompt_example"
    peer_manifest["cases"] = [
        {
            "case_id": "prompt-example-001",
            "case_path": "cases/prompt-example-001.json",
            "ground_truth_path": "ground_truth/prompt-example-001.json",
            "fixture_sha256": "a" * 64,
        }
    ]
    write_json(peer_revision / "manifest.json", peer_manifest)
    report = validate_dataset(revision, root, catalog_path=catalog)
    assert any("Scenario family crosses main" in error for error in report.errors)
    assert not (revision / "dataset.lock.json").exists()


def test_new_peer_revision_does_not_mutate_old_lock_validation(tmp_path):
    root, revision, catalog = make_revision(tmp_path)
    assert lock_dataset(revision, root, catalog).valid
    peer_revision = root / "eval/xss/dev/revisions/1"
    peer_case = json.loads((revision / "cases/xss-main-001.json").read_text("utf-8"))
    peer_case["dataset_split"] = "dev"
    peer_case["case_id"] = "dev-example-001"
    write_json(peer_revision / "cases/dev-example-001.json", peer_case)
    peer_manifest = json.loads((revision / "manifest.json").read_text("utf-8"))
    peer_manifest["dataset_id"] = "xss-dev"
    peer_manifest["dataset_split"] = "dev"
    peer_manifest["cases"] = [
        {
            "case_id": "dev-example-001",
            "case_path": "cases/dev-example-001.json",
            "ground_truth_path": "ground_truth/dev-example-001.json",
            "fixture_sha256": "a" * 64,
        }
    ]
    write_json(peer_revision / "manifest.json", peer_manifest)
    assert validate_dataset(revision, root, require_locked=True).valid


def test_historical_pilot_requires_audited_family_index(tmp_path):
    root, revision, catalog = make_revision(tmp_path)
    pilot_dir = root / "eval/pilot"
    pilot_dir.mkdir(parents=True)
    (pilot_dir / "ground_truth.lock.json").write_text("{}", encoding="utf-8")
    write_json(pilot_dir / "manifest.json", {"cases": [{"case_id": "p01"}]})
    report = validate_dataset(revision, root, catalog_path=catalog)
    assert any("Historical pilot family audit required" in e for e in report.errors)
    with pytest.raises(ValueError):
        lock_dataset(revision, root, catalog)
    lock_hash = hashlib.sha256(
        (pilot_dir / "ground_truth.lock.json").read_bytes()
    ).hexdigest()
    write_json(
        root / "eval/xss/pilot_family_index.json",
        {
            "schema_version": "SEC-EVAL-FAMILY-1.0",
            "source_dataset": "pilot",
            "pilot_lock_sha256": lock_hash,
            "review": {
                "status": "approved",
                "reviewer_id": "maintainer",
                "reviewer_type": "human",
                "reviewed_at": NOW,
            },
            "cases": [
                {
                    "case_id": "p01",
                    "scenario_family_id": "other-pilot-family",
                    "rationale": "Different mechanism",
                    "notable_mechanisms": ["other mechanism"],
                    "input_notes": [
                        {"input_index": 0, "contexts": [], "role": "primary_input"}
                    ],
                }
            ],
        },
    )
    assert validate_dataset(revision, root, catalog_path=catalog).valid
    with pytest.raises(ValueError, match="pilot family snapshot"):
        lock_dataset(revision, root, catalog)
    global_index = root / "eval/xss/pilot_family_index.json"
    revision_snapshot = revision / "pilot_family_snapshot.json"
    revision_snapshot.write_bytes(global_index.read_bytes())
    assert lock_dataset(revision, root, catalog).valid
    global_index.write_bytes(global_index.read_bytes() + b" ")
    assert validate_dataset(revision, root, require_locked=True).valid
    revision_snapshot.write_bytes(revision_snapshot.read_bytes() + b" ")
    assert not validate_dataset(revision, root, require_locked=True).valid


def test_attempt_result_pins_dataset_revision():
    base = {
        "schema_version": "SEC-EVAL-1.0",
        "case_id": "xss-main-001",
        "fixture_sha256": "a" * 64,
        "run_id": "run-001",
        "run_manifest_sha256": "b" * 64,
        "dataset_id": "xss-main",
        "dataset_revision": 1,
        "dataset_lock_sha256": "c" * 64,
        "attempt": 1,
        "started_at": datetime.now(timezone.utc),
        "completed_at": datetime.now(timezone.utc),
        "status": "completed",
        "inputs": [],
    }
    result = XssCaseResult.model_validate(base)
    assert result.dataset_revision == 1
    with pytest.raises(ValidationError):
        XssCaseResult.model_validate({**base, "expected_label": "harmless_reflection"})


def test_result_link_rejects_wrong_fixture_and_run_digest(tmp_path):
    root, revision, _ = make_revision(tmp_path)
    dataset = DatasetManifest.model_validate_json(
        (revision / "manifest.json").read_bytes()
    )
    run = RunManifest.model_validate(
        {
            "schema_version": "SEC-EVAL-1.0",
            "run_id": "run-001",
            "dataset_id": "xss-main",
            "dataset_revision": 1,
            "dataset_lock_sha256": "c" * 64,
            "rubric_version": "XSS-RUBRIC-1.0",
            "baseline_commit": "a" * 40,
            "evaluation_code_sha256": "b" * 64,
            "prompt_version": "p1",
            "prompt_sha256": "d" * 64,
            "model_name": "qwen3.5:2b",
            "model_digest": "e" * 64,
            "ollama_version": "test",
            "effective_settings": {"num_ctx": 4096, "temperature": 0},
            "machine_summary": "test machine",
            "started_at": datetime.now(timezone.utc),
        }
    )
    result = XssCaseResult.model_validate(
        {
            "schema_version": "SEC-EVAL-1.0",
            "case_id": "xss-main-001",
            "fixture_sha256": "f" * 64,
            "run_id": "run-001",
            "run_manifest_sha256": "d" * 64,
            "dataset_id": "xss-main",
            "dataset_revision": 1,
            "dataset_lock_sha256": "c" * 64,
            "attempt": 1,
            "started_at": datetime.now(timezone.utc),
            "completed_at": datetime.now(timezone.utc),
            "status": "completed",
            "inputs": [],
        }
    )
    report = validate_result_links(
        result,
        run,
        dataset,
        run_manifest_sha256="0" * 64,
        dataset_lock_sha256="c" * 64,
        normalized_input_count=1,
    )
    assert not report.valid
    assert len(report.errors) == 3
