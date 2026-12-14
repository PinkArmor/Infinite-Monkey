---
logic_id: LOGIC-CTX-009
category: context_referer_origin_trust
source_url: https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html
---

Access decisions must never depend solely on client-supplied routing provenance headers such as Referer, Origin, Host, or X-Forwarded-Host. An endpoint that returns 403 without a matching Referer or internal IP header and succeeds when those headers are spoofed fails to enforce server-side session and role context.
