---
logic_id: LOGIC-CTX-001
category: context_workflow_step_skip
source_url: https://portswigger.net/web-security/access-control#multi-step-processes
---

A multi-step checkout, onboarding, or approval flow expects step 1, step 2, and a final confirmation step in strict sequence. If step 3 only checks that the user is logged in and skips verifying server-side session completion of earlier steps, calling POST /checkout/confirm or POST /onboarding/complete directly completes the privileged workflow without passing verification or payment.
