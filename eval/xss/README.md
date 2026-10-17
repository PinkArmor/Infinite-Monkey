# SEC-EVAL-1.0 reflected-XSS contract

This directory contains the new dataset contract, not benchmark cases. The
historical pilot remains under `eval/pilot/` with its original paths and lock.
No main dataset has been frozen or run against Qwen.

`eval/common/schemas/models.py` owns reusable metadata, HTTP primitives,
provenance, manifests, locks, and result envelopes. `eval/xss/schemas/models.py`
adds one-transaction reflected-XSS cases, per-input GT, and raw observations.
The production analyzer receives only `case.transaction`; source, family,
split, and GT never enter the prompt through this contract.

Revisions live at `eval/xss/main/revisions/<number>/`. Each revision has
`cases/`, `ground_truth/`, `manifest.json`, and, after locking,
`source_snapshot.json` and `dataset.lock.json`. The manifest lists every
official case and explicit paths. `fixture_sha256` is the hash of the saved
Case file bytes. The lock seals saved Case, GT, manifest, rubric, and the
source snapshot bytes. Editing even whitespace after lock requires a new
revision. `schema_version` changes only when the format changes.

From the repo root, after a revision and source catalog exist:

```powershell
$env:PYTHONPATH = "backend;."
.\.venv\Scripts\python.exe -m eval.xss.validate_revision eval/xss/main/revisions/1 --catalog eval/xss/sources/catalog.json
.\.venv\Scripts\python.exe -m eval.xss.validate_revision eval/xss/main/revisions/1 --catalog eval/xss/sources/catalog.json --lock
.\.venv\Scripts\python.exe -m eval.xss.validate_revision eval/xss/main/revisions/1 --locked
```

`validate` is read-only. `--lock` creates only the deterministic source
snapshot and a new lock; it refuses an existing lock. The locked check reads
the source snapshot, not the live catalog. A main revision also requires an
audited `eval/xss/pilot_family_index.json` keyed to the exact historical pilot
lock hash, so pilot/main family leakage cannot be silently ignored. Before a
main revision is locked, copy the approved index bytes into that revision as
`pilot_family_snapshot.json`. The lock pins this snapshot and the historical
pilot lock; later edits to the global index do not change an old main revision.
This audit does not edit or migrate the pilot. New `dev`, `pilot`, `main`, and `prompt_example`
revisions are cross-checked for family overlap before locking. A locked
revision remains valid when unrelated peer revisions are added later.

The result schema contains actual observations only. It rejects expected
labels and preserves the production `OUTPUT_GROUNDING_FAILED` reason taxonomy.
The cross-file result validator in `eval/common/validators/result.py` checks
run/dataset identity and normalized-input coverage without reading GT.
Evaluation reports can join locked GT later; raw run files must not contain it.
