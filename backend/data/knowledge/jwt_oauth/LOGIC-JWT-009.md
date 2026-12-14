---
logic_id: LOGIC-JWT-009
category: jwt_claim_validation
source_url: https://datatracker.ietf.org/doc/html/rfc8725#section-3.11
---

Even with a valid signature, JWT security depends on validating standard claims including exp (expiration time), iss (issuer), and aud (audience). Omitting exp verification or accepting tokens whose exp claim has been removed or expired permits indefinite session reuse after logout or token expiry. Confirming missing claim validation requires submitting a token with an omitted or past exp claim and observing whether access remains granted.
