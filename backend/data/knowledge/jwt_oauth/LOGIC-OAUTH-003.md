---
logic_id: LOGIC-OAUTH-003
category: oauth_missing_state_csrf
source_url: https://portswigger.net/web-security/oauth#insufficient-csrf-protection
---

The OAuth 2.0 state parameter binds an authorization request to the initiating browser session to prevent cross-site request forgery. If an authorization request omits state or the client callback accepts an authorization code without verifying state against a per-session nonce, an attacker can force a victim to link or log into the attacker's OAuth account. Observing an absent state parameter on /authorize or /callback is a CSRF review indicator that must be confirmed by replaying the callback without a matching state.
