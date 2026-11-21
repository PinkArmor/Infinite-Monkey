---
logic_id: LOGIC-ZERO-001
category: missing_boolean_zero_value
source_url: synthetic://authentication/raw/other/go/missing-boolean-zero-value
---

A missing boolean guard may be decoded as the zero value false. A request that changes new_email can contain no require_reauth boolean; the observation says request boolean guard fields present: none. If authorization code uses that boolean directly, the omitted field and an explicit false value become indistinguishable, so status 200 returns a success email response without the required password step. Presence must be represented separately from value so a missing required guard is rejected rather than treated as disabled.
