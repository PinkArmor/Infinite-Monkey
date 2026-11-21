---
logic_id: LOGIC-COMPARE-002
category: missing_field_loose_comparison
source_url: https://cwe.mitre.org/data/definitions/697.html
---

A missing password, code, or token must fail the check before any comparison. Strict equality prevents null from matching an empty string or false, but null === null still passes when both sides are missing. The required field and stored reference must be validated as present before comparison. If the implementation uses ==, an empty body or a body the active parser cannot read makes the submitted side null. The signal on one transaction is a success status together with an absent field. Reject the request when that field is absent, empty, or the wrong type.
