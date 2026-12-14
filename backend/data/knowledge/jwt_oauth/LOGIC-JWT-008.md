---
logic_id: LOGIC-JWT-008
category: jwt_header_injection
source_url: https://portswigger.net/web-security/jwt#injecting-self-signed-jwts-via-the-kid-parameter
---

The kid header parameter selects which server-side key verifies a JWT. When kid is concatenated into a file path or database query without validation, values such as directory traversal to an empty or predictable file (for example /dev/null) can force verification against a known empty HMAC secret. Observing a kid header field only signals key-lookup logic and requires testing whether mutated kid values change verification behavior.
