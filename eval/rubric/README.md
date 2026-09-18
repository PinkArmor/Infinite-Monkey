# EVAL-01 draft annotation rubric

Status: **draft**. Pilot annotations must be blind to Qwen output. Version and
freeze this rubric after 8–10 pilot cases and before labeling the main dataset.
Do not weaken `harmless_reflection` to meet its support target.

The unit is a normalized input in one captured transaction. Mark whether that
input is reflected with provenance established as `literal`, `encoded`, or
`transformed`; otherwise use `none`. A literal substring match alone does not
prove reflection, especially for a one-character value. For each relevant
response span, mark `TRUE_REFLECTION`, `ACCIDENTAL_MATCH`, or `UNKNOWN` and its
context when evidence allows. Preserve unknown rather than guessing.

Use `reflected_xss_candidate` only when the captured evidence makes the
reflection worth further authorized review. It does **not** mean browser
execution or exploitability was confirmed. Use `harmless_reflection` only when
complete observed context and encoding/neutralization evidence support safety
within this transaction; ordinary benign-looking text is insufficient. Use
`insufficient_evidence` when reflection exists but provenance, context,
escaping, encoding, or response completeness is too weak for either stronger
label. Current model-call evaluation does not expect `no_xss` because the
production selector only calls the model for literal reflections and grounding
rejects `no_xss` when reflection exists. Zero-candidate transactions are
measured separately.

Annotator A and B label independently. If they disagree, the maintainer
adjudicates using the captured evidence and rubric, without viewing Qwen
output. Store both labels, final label, reason and lock time. If evidence
still cannot support a final class, lock `final_label: null` with a reason.
That null is dataset metadata, not a model output class. Pilot cases calibrate
the rubric and are excluded from main benchmark scores.
