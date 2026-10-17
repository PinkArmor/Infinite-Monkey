# Annotator A — reviewed AI-assisted labels

The maintainer has accepted the ten cases here, covering all 12 normalized
inputs. Review confirmation was recorded automatically on 2026-09-22 at
09:15:21 +07:00. This records the confirmation, not an inferred file-edit time.

The assistant prepared the proposals; the maintainer reviewed them and explicitly
accepted the P05/P06 explanation correction. Their label remains
`harmless_reflection` for the saved transaction only. The unsupported sentence
suggesting an encoded payload could bypass protection was replaced with:

> Capture này chưa cho biết cách xử lý payload khác hoặc khả năng bypass.

The old `ai_draft` directory has been consolidated here. Each file retains its
`draft_metadata` field for provenance, with `review_status: accepted`,
`reviewed_by`, and an automatically recorded timezone-aware `reviewed_at`.
`independent_annotation` and `official_submission` remain false: review is
complete, but these assisted records are not submissions under the independent
A/B protocol. Their pilot lock status is recorded separately in
`../../ground_truth.lock.json`, not in the historical `official_submission` flag.

`eval.pilot.run_pilot` now accepts these records under the explicit
`ai_assisted_human_review` protocol after the ground-truth lock passes. Metadata
also explicitly records `reviewer_type: human` and `ai_assistance: true`. Do not
remove provenance or duplicate these files as annotator B. This pilot does not
measure inter-human or independent inter-annotator agreement.

The detailed review table, backup of the user's edits and consolidation record
are local under `plan/eval_01_ai_review/`. From the repository root, check the
assisted records without starting any server:

```powershell
.\.venv\Scripts\python.exe .\plan\eval_01_ai_review\check_drafts.py
```

That checker validates hashes, input schemas, input coverage, spans and evidence
text. It does not establish semantic correctness or measure Qwen quality.

Current labels: 6 insufficient-evidence inputs, 2 harmless reflections, 4
unknown/null inputs and 0 XSS candidates. The candidate coverage limitation
remains relevant before the main benchmark. The canonical pilot completed on
2026-09-22; these labels were sealed beforehand and remain unchanged. Use the
post-run audit in `plan/eval_01_protocol_update/summarize_pilot.py` now; the older
pre-run checker intentionally refuses an already-populated results directory.
