import hashlib
import json
from pathlib import Path

import pytest
from app.features.injection_feature_extractor import InjectionFeatureExtractor
from app.services.http_normalizer import HttpNormalizer
from pydantic import ValidationError

from eval.pilot.blind import IndependentInput, PilotManifest, check_blind_state
from eval.schemas.models import CaseFixture

ROOT = Path(__file__).resolve().parents[2]


def test_ten_pilot_fixtures_are_pinned_and_local():
    manifest = PilotManifest.model_validate_json(
        (ROOT / "eval/pilot/manifest.json").read_text(encoding="utf-8")
    )
    assert len(manifest.cases) == 10
    assert all(entry.source_type == "local" for entry in manifest.cases)
    for entry in manifest.cases:
        raw = (ROOT / entry.fixture_path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == entry.fixture_sha256
        case = CaseFixture.model_validate(json.loads(raw))
        assert case.stage == "pilot"


def test_pilot_context_coverage_and_literal_misses_are_real():
    observed = {}
    for path in sorted((ROOT / "eval/pilot/cases").glob("*.json")):
        fixture = CaseFixture.model_validate_json(path.read_text(encoding="utf-8"))
        normalized = HttpNormalizer().normalize(fixture.transaction)
        features = InjectionFeatureExtractor().extract(normalized)
        observed[fixture.case_id] = [
            item.context.value for item in features.inputs[0].reflection_locations
        ]
    assert [observed[f"p{i:02d}"][0] for i in range(1, 5)] == [
        "HTML_TEXT",
        "HTML_ATTRIBUTE",
        "JAVASCRIPT",
        "URL",
    ]
    assert observed["p05"] == []
    assert observed["p06"] == []
    assert observed["p08"] == []
    assert len(observed["p09"]) > 5
    assert len(set(observed["p10"])) == 4


def test_pilot_model_run_is_blocked_before_blind_labels_exist(tmp_path: Path):
    source = ROOT / "eval/pilot"
    target = tmp_path / "eval/pilot"
    (target / "cases").mkdir(parents=True)
    (target / "manifest.json").write_bytes((source / "manifest.json").read_bytes())
    for fixture in (source / "cases").glob("*.json"):
        (target / "cases" / fixture.name).write_bytes(fixture.read_bytes())
    with pytest.raises(FileNotFoundError):
        check_blind_state(tmp_path, require_locked=True)

    (target / "cases/p01.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="Fixture hash mismatch"):
        check_blind_state(tmp_path)


def test_unknown_cannot_carry_model_class_or_lack_reason():
    with pytest.raises(ValidationError):
        IndependentInput(
            input_index=0,
            reflection_form="none",
            label_status="unknown",
            final_label="insufficient_evidence",
            reason="Not reflected",
        )
    with pytest.raises(ValidationError):
        IndependentInput(
            input_index=0,
            reflection_form="none",
            label_status="unknown",
            final_label=None,
        )
