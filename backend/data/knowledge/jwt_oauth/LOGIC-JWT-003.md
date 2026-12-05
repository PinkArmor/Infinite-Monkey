---
logic_id: LOGIC-JWT-003
category: jwt_unverified_signature
source_url: https://portswigger.net/web-security/jwt#accepting-arbitrary-signatures
---

Some applications decode a JWT payload directly from base64url or invoke a library decode helper instead of verifying the cryptographic signature. When signature verification is omitted, tokens with tampered payload claims such as elevated role, is_admin, or another user identifier continue to be accepted even when the signature segment is invalid or unchanged. A single valid request carrying a JWT only shows token presence; verification requires mutating a claim without re-signing and observing whether privileged state is accepted.
