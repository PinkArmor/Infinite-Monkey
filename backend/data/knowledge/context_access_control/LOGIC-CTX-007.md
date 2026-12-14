---
logic_id: LOGIC-CTX-007
category: context_referer_origin_trust
source_url: https://portswigger.net/web-security/access-control#referer-based-access-control
---

Referer-based access control trusts the HTTP Referer or Origin header to verify that a privileged request originated from an allowed admin console, internal workflow page, or same-origin portal. Because attackers control all HTTP headers on requests they issue, supplying Referer: /admin or an internal Origin bypasses the contextual check.
