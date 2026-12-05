---
logic_id: LOGIC-OAUTH-006
category: oauth_code_pkce_replay
source_url: https://oauth.net/2/pkce/
---

Proof Key for Code Exchange (PKCE, RFC 7636) prevents authorization code interception by requiring a cryptographic code_verifier during token redemption that matches the code_challenge sent to /authorize. A server that accepts code_challenge at authorization time yet skips code_verifier checking on /token silently downgrades PKCE protection. Confirming this requires testing /token without code_verifier or with a mismatched verifier.
