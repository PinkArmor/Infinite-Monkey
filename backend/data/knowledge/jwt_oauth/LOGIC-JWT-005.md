---
logic_id: LOGIC-JWT-005
category: jwt_weak_hmac_or_alg_confusion
source_url: https://portswigger.net/web-security/jwt/algorithm-confusion
---

Algorithm confusion occurs when a server verifies RS256 tokens using an RSA public key, yet allows the incoming JWT header to switch alg to HS256 and passes the same public key bytes as an HMAC secret. Because the public key may be exposed via JWKS or predictable, an attacker can forge HMAC-signed tokens. Observing an asymmetric JWT header such as RS256 is only a review signal; algorithm confusion requires checking whether HS256 tokens are accepted by the endpoint.
