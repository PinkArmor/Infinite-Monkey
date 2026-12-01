---
logic_id: LOGIC-CTX-010
category: context_route_or_method_override
source_url: https://portswigger.net/web-security/access-control#platform-misconfiguration
---

Frameworks and reverse proxies support non-standard routing override headers such as X-Original-URL and X-Rewrite-URL. If a front-end policy checks the external request path (for example /public or /) while the back-end dispatches the path named in X-Original-URL, sending a harmless public URL with X-Original-URL pointing to a restricted workflow action bypasses access control.
