---
logic_id: LOGIC-LOGOUT-002
category: session_invalidation
source_url: https://cwe.mitre.org/data/definitions/613.html
---

A session issued before logout, a credential change, or a timeout can remain accepted when the server does not revoke outstanding ids at that event. The response may show that the event succeeded and still omit a Set-Cookie that expires the existing session. The hypothesis is that previously issued ids still pass the session check. This transaction does not show those later requests.
