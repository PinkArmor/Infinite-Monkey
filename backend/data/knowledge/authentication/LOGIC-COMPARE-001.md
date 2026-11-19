---
logic_id: LOGIC-COMPARE-001
category: missing_field_loose_comparison
source_url: https://www.php.net/manual/en/types.comparisons.php
---

If a required field is missing, a form parser often binds it as null. With loose equality (==), PHP evaluates null == "" and null == false as true. A check written as submitted == stored then succeeds when both sides are empty: the field was not sent, and the stored password, code, or token was missing, expired, or never loaded. The response is often status 200 with a success body. The defect is the comparison of a missing field, not the path name.
