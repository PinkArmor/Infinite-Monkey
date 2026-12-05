---
logic_id: LOGIC-OAUTH-007
category: oauth_scope_client_trust
source_url: https://portswigger.net/web-security/oauth#flawed-scope-validation
---

An OAuth client or resource server can suffer privilege escalation when requested scope values (such as admin or write) are accepted without verifying user consent and client authorization, or when a client trusts an access token without verifying its audience (aud) and client_id. Observing scope or response_type=token parameters only identifies OAuth token flow; confirming scope escalation requires requesting an elevated scope and verifying whether the granted token or response reflects it.
