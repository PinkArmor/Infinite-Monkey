---
logic_id: LOGIC-CTX-004
category: context_state_transition_bypass
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks
---

State-dependent access control requires validating the target resource's current lifecycle state before allowing a transition. Calling refund, approve, cancel, or modify endpoints on an object whose server state is already locked, completed, shipped, or rejected succeeds when handlers enforce user identity only and omit state-transition guards.
