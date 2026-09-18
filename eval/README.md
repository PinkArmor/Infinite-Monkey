# EVAL-01 evaluation infrastructure

This package evaluates saved, selected HTTP transactions against the frozen
production reflected-XSS analyzer. It does not browse, probe, or send requests
to a target. The complete design and acceptance rules are in
`../plan/eval_01_xss_evaluation_baseline.md` (local-only plan).

Current state: schemas, guarded single-case replay, and aggregate metrics are
available. **No pilot or main benchmark has been run.** The fresh Burp UI Exit
Gate passed on 2026-09-18. Pilot execution still requires a reviewed baseline
checkpoint commit and its runtime manifest.
The tracked [draft rubric](rubric/README.md) explains the annotation rules;
the local plan records the full Q1–Q25 design discussion.

Layout:

- `pilot/`: 8–10 rubric-calibration cases, excluded from final scores.
- `local/cases/`: controlled synthetic transactions and annotations.
- `main/`: final case references/annotations after rubric freeze.
- `academy/metadata/`: non-sensitive metadata and SHA-256 only. Academy
  transaction bodies belong in ignored `academy/fixtures/`.
- `rubric/`: locked labeling instructions once pilot is complete.
- `schemas/`, `harness/`, `metrics.py`: evaluation-only code.
- `reports/`: run artifacts and summary reports.

Keep a `CaseFixture` JSON (saved `HttpTransaction`) separate from a
`CaseAnnotations` JSON (locked adjudicated labels). The harness assembles them
only when replaying. Annotation files must cover **every normalized input**.
The `input_index` is the position returned by the
production `HttpNormalizer`, not the query-string position. For Academy cases,
`sanitized_sha256` hashes canonical UTF-8 JSON of the *sanitized transaction*
(`transaction_digest` in `harness/runner.py`); original raw traffic is never
hashed into the report. An unknown classification is `final_label: null` with
`label_locked_at` set, not a fifth model label. Each selected span without a
ground-truth provenance label remains `UNKNOWN` and is excluded from evidence
precision while counted in the unknown rate.

Only after UI Exit Gate and checkpoint commit, create a manifest with
`ui_exit_gate_passed: true`, the reviewed `checkpoint_commit`, the frozen
baseline `rubric_version`, branch, `model`, Ollama endpoint/timeout/version, Burp caller
timeout, machine summary, and `recorded_at`. The guard also requires
`rubric_frozen: true` for a main benchmark case (pilot uses the draft rubric) and
checks the production source tree against that commit and rejects untracked
production code. The manifest is a human-reviewed acceptance record; merely
setting its boolean does not constitute a real UI check.

From the repository root in PowerShell, for a reviewed case:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.harness.run --manifest eval/baseline.json --fixture eval/local/cases/example.json --annotations eval/local/labels/example.json --output eval/reports/example.attempt1.json
```

The command uses the production FastAPI route in process and the configured
local Ollama client. It never reads the target URL over the network. The
result file is created exclusively (`x` mode) so an attempt cannot be silently
overwritten. It records only safe counts, labels, offsets, contexts, and
timings; no request body, model text, or response body is serialized. The
evaluation wrappers delegate to the original client/parser and restore the
analyzer afterward. Case annotations and fixtures remain read-only.

The benchmark protocol, cold/warm separation, annotation adjudication and
final report are **not** automated by this single-case runner. Do not call
EVAL-01 complete merely because the harness works.

After all main cases have immutable attempt artifacts, aggregate them without
calling the model again:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.harness.report --case-result eval/reports/case1.attempt1.json --case-result eval/reports/case2.attempt1.json --output eval/reports/summary.json
```

The aggregator rejects pilot cases, duplicate case IDs, and mixed production,
rubric, or harness versions. A class with fewer than five model-call cases is
marked ineligible for a three-class headline metric. Check the denominators
and limitations before interpreting any score.
