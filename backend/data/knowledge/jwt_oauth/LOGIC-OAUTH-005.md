---
logic_id: LOGIC-OAUTH-005
category: oauth_code_pkce_replay
source_url: https://datatracker.ietf.org/doc/html/rfc9700#section-4.10
---

OAuth authorization codes must be single-use, bound to client_id and redirect_uri, and protected with PKCE (code_challenge and code_verifier) for public clients. If the token endpoint accepts a code without validating code_verifier or allows the same authorization code to be exchanged more than once, an intercepted code can be replayed to obtain tokens. Observing a /token or /callback exchange without PKCE parameters warrants active testing of missing code_verifier or code replay.
