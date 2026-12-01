---
logic_id: LOGIC-OAUTH-008
category: oauth_scope_client_trust
source_url: https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.2
---

RFC 9700 deprecates the OAuth implicit grant (response_type=token) because access tokens returned in URL fragments or trusted directly by the client without server-side code exchange can be replayed across clients (confused deputy) or leaked in browser history and referrers. A single implicit-flow request requires testing whether tokens or elevated scopes are accepted without server-side validation.
