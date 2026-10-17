# EVAL-01 annotation rubric

Version: `EVAL-01-RUBRIC-0.1` (pilot draft). The unit is one normalized input in
one saved HTTP transaction. Labels describe the observed response only; they do
not confirm exploitability or endpoint-wide safety. The classification rules
remain version 0.1. Annotation methodology is selected separately in the pilot
manifest: independent A/B plus adjudication, or AI-assisted annotation followed
by explicit human review. Both protocols must finish before Qwen results exist.
The current pilot uses AI-assisted human review and does not measure
inter-human or independent inter-annotator agreement. Fixture design intent
describes coverage, not its ground-truth label.

For every normalized input, first decide whether the captured response contains
a causally attributable reflection. Use `reflection_form: literal` for the same
decoded input bytes, `encoded` when response encoding preserves the input's
meaning, `transformed` for another demonstrable transformation, and `none` when
there is no supported reflection. A substring match alone is insufficient for
short/common values. Mark ambiguous matches `UNKNOWN` provenance and describe
the uncertainty. Do not infer causality solely from the extractor's locations.

For a reflected input, classify from the whole observed transaction:

- `reflected_xss_candidate`: grounded captured context warrants further
  authorized review. It does not claim browser execution.
- `harmless_reflection`: reflection, context, relevant characters, and suitable
  encoding/escaping/neutralization are visible in a sufficiently complete
  response. The conclusion is limited to that captured transaction.
- `insufficient_evidence`: a reflection exists, but the capture cannot support
  either stronger class. Plain benign-looking text alone is insufficient for
  `harmless_reflection`.

If provenance or classification cannot be established, set `label_status` to
`unknown`, `final_label` to null, and give a concrete reason. For an input with
`reflection_form: none`, use the same unknown/null classification fields and
explain that it is outside the model-call classification matrix. `unknown` is
dataset metadata, never a fourth model class.

Mark each relevant response span with zero-based character `offset`, positive
`length`, `expected_context`, and provenance: `TRUE_REFLECTION`,
`ACCIDENTAL_MATCH`, or `UNKNOWN`. Verify that offsets point into the saved
response body. Use `HTML_TEXT`, `HTML_ATTRIBUTE`, `JAVASCRIPT`, `URL`, or
`UNKNOWN`; if the capture cannot establish context, use `UNKNOWN` or null.

Annotators label all ten cases under one rubric version. For independent A/B,
compare only after both sets are complete and adjudicate without Qwen output.
For assisted review, record the AI origin, human reviewer and acceptance; a
pending or rejected case cannot be locked. Unresolved ground truth can remain
unknown/null with a reason when the human accepts that uncertainty.

Lock all annotations with timezone-aware timestamps and fixture hashes before
the first model run. The lock also seals the source label bytes, rubric and
pilot manifest. If classification rules change, increment 0.1 to 0.2 and
re-label all ten pilot cases. This methodology clarification does not change
the classification rules. After pilot acceptance, publish version 1.0 with an
explicit change log; the main benchmark uses only that frozen version.
