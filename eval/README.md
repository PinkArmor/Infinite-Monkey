# EVAL-01: passive reflected-XSS evaluation

The production baseline is commit `c24788c66971d25054d4966328792f74bf970875`.
The Burp UI Exit Gate passed on 2026-09-18. Ten local pilot fixtures, rubric
`EVAL-01-RUBRIC-0.1`, a fixture hash manifest, blind-state guard, and a guarded
pilot runner are prepared. **The canonical pilot completed on 2026-09-22;
no main Qwen run has occurred.** There are 10 case attempts, 7 Qwen calls,
6 valid outputs, one grounding failure (P02) and a classification mismatch
(P10). See [canonical pilot results](pilot/results/README.md). The
runtime baseline manifest remains local at `../plan/eval_01_baseline_manifest.json`.

As of 2026-09-22, the maintainer has reviewed and accepted assistant-prepared
labels for all 12 inputs across the ten cases. These are consolidated in
[annotator_a](pilot/labels/annotator_a/README.md) with explicit assisted
provenance. Review, ground-truth locking and the first pilot execution are complete.
The runner now supports both `independent_ab` and `ai_assisted_human_review`.
This pilot selects the assisted protocol; it does not measure inter-human or
independent inter-annotator agreement. A common ground-truth lock seals the
accepted annotation sources before either method can run.

The pilot contains controlled saved transactions. It does not browse targets,
send probes, or confirm exploitability. The preferred two sanitized Academy
cases were deferred because a second suitable capture is not available; this
limits pilot representativeness. Academy transaction bodies belong in ignored
`academy/fixtures/` or local `plan/`, never tracked here.

Read [the rubric](rubric/README.md) and [annotation handoff](pilot/ANNOTATION.md)
before labeling. Under the independent protocol, A/B label separately and the
maintainer adjudicates before Qwen output. Under the assisted protocol, the
maintainer explicitly reviews and accepts the AI-assisted annotations. A response match alone
does not prove that an input caused it. Each normalized input needs a label;
unknown ground truth uses `label_status: unknown`, `final_label: null`, and a
reason. Unknown is dataset metadata, not a fourth model class.

The pilot manifest pins SHA-256 hashes of fixture file bytes. Its public fields
do not contain the fixture design intent. Case annotations must reference the
same fixture hash. The guard checks hashes, case count, every normalized input,
response span bounds, rubric version, protocol-specific review metadata,
timezone-aware timestamps, absence of model output fields, and an empty results
directory. `pilot/ground_truth.lock.json` seals the manifest, rubric, fixtures
and source label bytes, so later edits fail the gate.

From the repo root in PowerShell:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.pilot.blind
.\.venv\Scripts\python.exe -m eval.pilot.blind --lock
.\.venv\Scripts\python.exe -m eval.pilot.blind --require-locked
```

Run `--lock` only once after the selected protocol's reviews are complete.
After `--require-locked` passes and local Ollama has the baseline model/config,
run one canonical attempt per case:

```powershell
$env:PYTHONPATH = "backend;."
$env:LLM_BASE_URL = "http://127.0.0.1:11434"
$env:LLM_MODEL = "qwen3.5:2b"
$env:LLM_TIMEOUT_SECONDS = "120"
.\.venv\Scripts\python.exe -m eval.pilot.run_pilot
```

The runner calls the production FastAPI composition in process. It writes
results with exclusive create mode, never overwrites an attempt, and records
only safe counts, labels, offsets, contexts, and timings. It does not serialize
request or response bodies, model text, or prompts. A timeout, malformed output,
schema rejection, or grounding failure remains the canonical first attempt.
Run and attempt reservations are written before model execution; an interrupted
or completed run blocks an automatic restart. Never delete these files to retry
for a better result. After model execution begins, the pre-run guard intentionally
rejects the populated results directory. Results record the annotation method
and ground-truth lock digest as well as the runtime and evaluation-code digests.

`schemas/`, `harness/`, and `metrics.py` support the later main benchmark.
The main rubric and dataset are not frozen. The report aggregator refuses pilot
cases, duplicate IDs, or mixed baselines. A class with fewer than five
model-call cases cannot support a three-class headline metric.
