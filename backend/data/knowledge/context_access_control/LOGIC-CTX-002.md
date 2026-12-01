---
logic_id: LOGIC-CTX-002
category: context_workflow_step_skip
source_url: https://cwe.mitre.org/data/definitions/841.html
---

CWE-841 occurs when an endpoint relies on a client-supplied step or stage parameter such as step=3, stage=final, or phase=complete to decide which workflow handler runs. Submitting the final step value directly jumps past intermediate validation, CAPTCHA, OTP confirmation, or manager approval checks because the server trusts client state instead of session-persisted workflow progress.
