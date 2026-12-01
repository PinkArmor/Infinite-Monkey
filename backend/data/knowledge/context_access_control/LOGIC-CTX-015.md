---
logic_id: LOGIC-CTX-015
category: context_client_attribute_trust
source_url: https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
---

Context-dependent authorization policies must derive eligibility, subscription tier, approval status, and tenant features from server-side storage rather than binding request parameters directly into domain models. Accepting unexpected context properties like internal=true or approved_by=admin violates server-enforced contextual access boundaries.
