---
logic_id: LOGIC-CTX-006
category: context_state_transition_bypass
source_url: https://portswigger.net/web-security/logic-flaws
---

Contextual business-logic state bypasses allow actions intended only for draft, pending, or unverified resources to execute on closed or finalized items, or allow claiming one-time actions multiple times. The authorization boundary depends on the object's execution context and current status rather than static user role alone.
