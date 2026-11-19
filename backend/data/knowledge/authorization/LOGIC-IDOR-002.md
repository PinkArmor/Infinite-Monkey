---
logic_id: LOGIC-IDOR-002
category: direct_object_reference
source_url: https://portswigger.net/web-security/access-control/idor
---

A path, query, or body may carry a long UUID or other random identifier instead of a number. This is an object reference kind: UUID. Path object references can be long and random, but the representation reduces guessing and does not replace an ownership check. If the caller already possesses another actor's UUID, the server must still reject a lookup outside the caller's scope. Unpredictability of the identifier is not authorization.
