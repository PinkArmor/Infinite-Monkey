---
logic_id: LOGIC-CTX-013
category: context_client_attribute_trust
source_url: https://portswigger.net/web-security/logic-flaws/examples
---

Trusting client-supplied contextual flags such as verified=true, approved=true, is_verified=1, mfa_passed=true, or fee_waived=true allows users to self-assert business context that should only be set server-side after prior checks pass. Modifying boolean or string context attributes in JSON or form bodies bypasses conditional gates.
