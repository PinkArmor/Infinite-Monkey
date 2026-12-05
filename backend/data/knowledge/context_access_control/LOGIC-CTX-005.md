---
logic_id: LOGIC-CTX-005
category: context_state_transition_bypass
source_url: https://cwe.mitre.org/data/definitions/840.html
---

When an endpoint accepts status, state, or action parameters in a request body or query string (for example status=approved, state=completed, action=unlock), modifying the target state directly lets a caller force an illegal lifecycle transition without going through required authorization preconditions or review gates.
