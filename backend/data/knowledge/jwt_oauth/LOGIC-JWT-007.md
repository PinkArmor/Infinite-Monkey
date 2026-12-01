---
logic_id: LOGIC-JWT-007
category: jwt_header_injection
source_url: https://portswigger.net/web-security/jwt#jwt-header-parameter-injections
---

JWT headers may contain jwk or jku parameters intended to identify the signing key. If a server directly trusts an embedded jwk public key or fetches keys from an unvalidated jku URL inside the untrusted header, an attacker can sign forged tokens with their own private key and match the verification check. Presence of jwk or jku in a header warrants active verification, not an immediate vulnerability claim.
