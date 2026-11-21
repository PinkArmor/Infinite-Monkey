---
logic_id: LOGIC-HPP-003
category: http_parameter_pollution
source_url: https://medium.com/@bughuntersjournal/15-copy-paste-curl-one-liners-to-test-an-api-for-idor-auth-bypass-and-cors-db436bd7120b
---

The same object reference can appear in both query and body, or multiple parsers can select different duplicate values from one location. A gateway may authorize the first value while the handler loads the last value, or authorize the query value while the body is persisted. The authorization decision and the business operation must consume one canonical value and reject ambiguous duplicates.
