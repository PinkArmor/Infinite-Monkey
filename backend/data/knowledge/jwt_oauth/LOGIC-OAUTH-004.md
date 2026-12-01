---
logic_id: LOGIC-OAUTH-004
category: oauth_missing_state_csrf
source_url: https://datatracker.ietf.org/doc/html/rfc6749#section-10.12
---

RFC 6749 Section 10.12 requires clients to bind an opaque, unguessable state value to the user agent session and reject callbacks whose state is missing or mismatched. Accepting callbacks with a static, empty, or mismatched state enables login CSRF and social account hijacking. Verification requires sending a callback request with state omitted or altered and observing whether the session is still granted.
