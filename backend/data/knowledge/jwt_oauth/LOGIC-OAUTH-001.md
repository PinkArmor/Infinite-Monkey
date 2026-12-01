---
logic_id: LOGIC-OAUTH-001
category: oauth_redirect_uri_bypass
source_url: https://portswigger.net/web-security/oauth/grant-types#leaking-authorization-codes-and-access-tokens
---

In OAuth 2.0 authorization flows, the authorization server redirects the user agent back to redirect_uri carrying the authorization code or access token. When the server validates redirect_uri using loose prefix, suffix, substring, or regex matching instead of exact pre-registered URI comparison, an attacker can supply a redirect_uri on an attacker-controlled host or subdomain and intercept the credential. Seeing redirect_uri on an authorization request only indicates redirection logic; active testing must check whether an untrusted redirect_uri is reflected in a 3xx Location header.
