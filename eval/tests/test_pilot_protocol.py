import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from eval.pilot import blind

ROOT = Path(__file__).resolve().parents[2]


def make_assisted_pilot(root: Path) -> Path:
    pilot = root / "eval/pilot"
    shutil.copytree(ROOT / "eval/pilot/cases", pilot / "cases")
    shutil.copytree(
        ROOT / "eval/pilot/labels/annotator_a", pilot / "labels/annotator_a"
    )
    (root / "eval/rubric").mkdir()
    shutil.copy2(ROOT / "eval/rubric/README.md", root / "eval/rubric/README.md")
    manifest = json.loads((ROOT / "eval/pilot/manifest.json").read_text("utf-8"))
    manifest.update(
        annotation_method="ai_assisted_human_review",
        expected_input_count=12,
        status="awaiting_blind_annotation",
    )
    (pilot / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for path in (pilot / "labels/annotator_a").glob("p*.json"):
        data = json.loads(path.read_text("utf-8"))
        data["draft_metadata"].update(reviewer_type="human", ai_assistance=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    return pilot


def test_accepted_assisted_labels_lock_and_load_without_fabricating_ab(tmp_path):
    pilot = make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)

    manifest = blind.check_blind_state(tmp_path, require_locked=True)
    cases = blind.load_locked_cases(tmp_path)

    assert manifest.annotation_method == "ai_assisted_human_review"
    assert len(cases) == 10
    assert sum(len(case.annotations) for case in cases) == 12
    assert all(
        item.label_locked_at is not None
        and item.annotator_a_label is None
        and item.annotator_b_label is None
        for case in cases
        for item in case.annotations
    )
    assert cases[4].annotations[0].final_label == "harmless_reflection"
    assert cases[8].annotations[0].final_label is None
    assert not (pilot / "labels/annotator_b").exists()
    assert not (pilot / "adjudicated").exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("review_status", "pending"),
        ("review_status", "rejected"),
        ("reviewed_by", " "),
        ("reviewer_type", "ai"),
        ("ai_assistance", False),
        ("independent_annotation", True),
        ("reviewed_at", "2026-09-21T10:00:00"),
        ("reviewed_at", "2099-01-01T10:00:00+07:00"),
    ],
)
def test_unaccepted_or_untrustworthy_review_cannot_lock(tmp_path, field, value):
    pilot = make_assisted_pilot(tmp_path)
    path = pilot / "labels/annotator_a/p05.json"
    data = json.loads(path.read_text("utf-8"))
    data["draft_metadata"][field] = value
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError):
        blind.lock_pilot(tmp_path)
    assert not (pilot / "ground_truth.lock.json").exists()


def test_post_lock_label_edits_are_rejected_even_if_schema_still_valid(tmp_path):
    pilot = make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)
    path = pilot / "labels/annotator_a/p01.json"
    data = json.loads(path.read_text("utf-8"))
    data["annotations"][0]["final_label"] = "reflected_xss_candidate"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="changed after lock"):
        blind.load_locked_cases(tmp_path)
    with pytest.raises(FileExistsError, match="already locked"):
        blind.lock_pilot(tmp_path)


def test_incomplete_inputs_or_bad_spans_cannot_lock(tmp_path):
    pilot = make_assisted_pilot(tmp_path)
    path = pilot / "labels/annotator_a/p10.json"
    original = json.loads(path.read_text("utf-8"))
    incomplete = {**original, "annotations": original["annotations"][:1]}
    path.write_text(json.dumps(incomplete), encoding="utf-8")
    with pytest.raises(ValueError, match="Every normalized input"):
        blind.lock_pilot(tmp_path)
    original["annotations"][0]["spans"][0]["offset"] = 99999
    path.write_text(json.dumps(original), encoding="utf-8")
    with pytest.raises(ValueError, match="out-of-bounds"):
        blind.lock_pilot(tmp_path)


def test_prior_model_artifact_prevents_lock_or_new_pilot_run(tmp_path):
    pilot = make_assisted_pilot(tmp_path)
    blind.lock_pilot(tmp_path)
    (pilot / "results").mkdir()
    (pilot / "results/run_started.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="result artifacts"):
        blind.load_locked_cases(tmp_path)


def test_independent_ab_protocol_still_requires_and_loads_both_submissions(tmp_path):
    pilot = make_assisted_pilot(tmp_path)
    manifest_path = pilot / "manifest.json"
    manifest = json.loads(manifest_path.read_text("utf-8"))
    manifest["annotation_method"] = "independent_ab"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    now = datetime.now(timezone.utc)
    submitted = (now - timedelta(minutes=2)).isoformat()
    adjudicated = (now - timedelta(minutes=1)).isoformat()
    (pilot / "labels/annotator_b").mkdir()
    (pilot / "adjudicated").mkdir()
    for path in (pilot / "labels/annotator_a").glob("p*.json"):
        assisted = json.loads(path.read_text("utf-8"))
        final_items = []
        for name in ["annotator_a", "annotator_b"]:
            label = {k: v for k, v in assisted.items() if k != "draft_metadata"}
            label.update(
                annotator_id=name, annotator_type="human", submitted_at=submitted
            )
            (pilot / "labels" / name / path.name).write_text(
                json.dumps(label), encoding="utf-8"
            )
        for item in assisted["annotations"]:
            final_items.append(
                {
                    "input_index": item["input_index"],
                    "reflection_form": item["reflection_form"],
                    "annotator_a_label": item["final_label"],
                    "annotator_b_label": item["final_label"],
                    "final_label": item["final_label"],
                    "label_status": item["label_status"],
                    "adjudication_reason": item["reason"],
                    "label_locked_at": adjudicated,
                    "expected_context": item["expected_context"],
                    "spans": item["spans"],
                }
            )
        final = {k: v for k, v in assisted.items() if k != "draft_metadata"}
        final["annotations"] = final_items
        (pilot / "adjudicated" / path.name).write_text(
            json.dumps(final), encoding="utf-8"
        )
    blind.lock_pilot(tmp_path)
    cases = blind.load_locked_cases(tmp_path)
    assert len(cases) == 10
    assert cases[4].annotations[0].annotator_b_label == "harmless_reflection"
