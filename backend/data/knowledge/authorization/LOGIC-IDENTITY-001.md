---
logic_id: LOGIC-IDENTITY-001
category: identity_parameter_trust
source_url: https://medium.com/@georgezakary60/how-a-single-json-parameter-allowed-unauthorized-manipulation-idor-842c5ef30110
---

An application may accept a user, owner, participant, affiliate, or account identifier from the request and use it as the object scope, while deriving the authenticated actor independently. If the supplied identity is not bound to the current session, changing it can modify or read another actor's object. Ownership must be derived from trusted authentication state or checked against the supplied identifier.
