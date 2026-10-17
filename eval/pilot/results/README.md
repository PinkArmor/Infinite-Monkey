# Canonical EVAL-01 pilot — 2026-09-22

Ten cases ran once under `ai_assisted_human_review`, with 12 ground-truth
inputs, 7 Qwen calls and 6 parser-valid outputs. The records are canonical,
including the P02 grounding failure and P10 classification mismatch.

Do not delete or overwrite these files to rerun a failed case. The run-start
reservation intentionally makes the pre-model guard reject another execution.
`run_completed.json` confirms the roster finished; HTTP success is not a label
correctness claim.

P05/P06 had zero model calls: the frozen extractor only finds literal
reflections and missed their encoded values. P10 predicted an XSS candidate
against an insufficient-evidence label. There were no ground-truth XSS
candidates and no model calls with harmless ground truth, so this pilot cannot
support three-class headline metrics. Unknown/null labels are not negatives.

No inter-human or independent inter-annotator agreement was measured. There is
no main benchmark run. Full local review: `plan/eval_01_protocol_update/pilot_review.md`.
Locked sources remain unchanged; the production baseline remains
`c24788c66971d25054d4966328792f74bf970875`.
