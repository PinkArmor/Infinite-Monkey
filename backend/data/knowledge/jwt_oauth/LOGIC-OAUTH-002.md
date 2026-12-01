---
logic_id: LOGIC-OAUTH-002
category: oauth_redirect_uri_bypass
source_url: https://datatracker.ietf.org/doc/html/rfc9700#section-4.1
---

RFC 9700 requires exact string matching of redirect_uri against pre-registered values for confidential and public OAuth clients. Partial path matching or open redirect vulnerabilities on a whitelisted client origin allow chaining the OAuth callback to leak the authorization code via Referer or query parameters. Observation of redirect_uri parameters requires testing alternative URI variants to confirm whether strict matching is enforced.
