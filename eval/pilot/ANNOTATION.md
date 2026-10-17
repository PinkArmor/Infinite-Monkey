# Pilot annotation handoff

Current preparation update (2026-09-22): the maintainer has accepted the
assistant-prepared labels for all ten cases and 12 inputs. They are consolidated
under [Annotator A's assisted records](labels/annotator_a/README.md); the separate
`ai_draft` directory has been removed. Provenance and review timestamps are
recorded, with no claim of independent A/B agreement. The canonical Qwen pilot
completed once on 2026-09-22; see [results](results/README.md). The sealed GT is
unchanged. The pre-run commands below document the workflow; do not run another
pilot or remove results to bypass the existing-attempt guard.
The model-run guard now supports both protocols. The selected
`annotation_method` is `ai_assisted_human_review`; accepted assisted files are
loaded directly from `labels/annotator_a/`. No B files or synthetic adjudication
are needed for this method. The old `draft_metadata` key is retained for source
compatibility. It records `reviewer_type: human`, `ai_assistance: true`, the
reviewer, acceptance and timezone-aware preparation/review timestamps.

Before the first model call, seal all ten cases and 12 inputs once:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.pilot.blind --lock
.\.venv\Scripts\python.exe -m eval.pilot.blind --require-locked
```

`ground_truth.lock.json` records the common lock time and hashes of the source
labels, fixture files, rubric and pilot manifest. Loaded assisted cases receive
this lock time without inventing A/B decisions. Label changes after locking
are rejected. Do not reformat or edit sealed files after the gate passes.
The ground truth lock and model result records identify the annotation method;
this pilot must not report inter-human or independent inter-annotator agreement.

The runner reserves `results/run_started.json` and each attempt before model
execution. A completed API failure is a result, not permission to retry. An
interruption leaves a reservation and blocks another run. After a run has begun,
the pre-run guard deliberately fails because results now exist; use the saved
artifacts for audit rather than removing them to make the guard pass again.

## Alternative independent A/B protocol

Read [rubric 0.1](../rubric/README.md) and the ten JSON fixtures in `cases/`.
Do not inspect `results/`, previous Academy findings, or Qwen output until all
blind annotations are adjudicated. The local-only plan records the design
intent of each case; annotators should use the fixture and rubric alone.

For each case, annotator A writes `labels/annotator_a/pNN.json`; B writes
`labels/annotator_b/pNN.json`. Use this shape with one entry for **every** input
returned by `HttpNormalizer`, including path and header inputs:

```json
{
  "case_id": "pNN",
  "rubric_version": "EVAL-01-RUBRIC-0.1",
  "fixture_sha256": "copy the exact hash from manifest.json",
  "annotator_id": "annotator_a",
  "annotator_type": "human",
  "submitted_at": "2026-09-18T22:30:00+07:00",
  "annotations": [
    {
      "input_index": 0,
      "reflection_form": "none",
      "label_status": "unknown",
      "final_label": null,
      "reason": "State the evidence-based reason for this decision.",
      "expected_context": null,
      "spans": []
    }
  ]
}
```

The example shows the file structure, not a suggested label for any case.
For reflected inputs, choose `literal`, `encoded`, or `transformed`; use
`labeled` plus one of the three rubric classes only when supportable.
Spans have `offset`, `length`, `provenance`, and `expected_context`.
`annotator_id` must match its directory. Set `annotator_type` to `human` or
`ai_independent` honestly.

After A and B complete all ten, the maintainer compares them blind and creates
`adjudicated/pNN.json` using `CaseAnnotations` in `eval/schemas/models.py`.
It includes `fixture_sha256`, A/B labels, final label/status, any disagreement
reason/adjudicator, and timezone-aware `label_locked_at` for every input.
Unknown final labels need an explicit `adjudication_reason`.

From the repo root, check fixture integrity now:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.pilot.blind
```

When **all ten** blind files and adjudicated files are complete, run:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.pilot.blind --require-locked
```

Only then may `eval.pilot.run_pilot` run Qwen. Its output files are created
exclusively, one per case; a failed model/parser attempt remains the canonical
attempt. If model execution is interrupted, stop and review saved attempts
before deciding how to handle the remaining cases.
