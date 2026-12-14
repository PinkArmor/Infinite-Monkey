---
logic_id: LOGIC-CTX-014
category: context_client_attribute_trust
source_url: https://cwe.mitre.org/data/definitions/472.html
---

CWE-472 (External Control of Assumed-Immutable Web Parameter) occurs when hidden fields, query parameters, cookies, or JSON attributes carry workflow context such as tier=enterprise, discount_approved=true, role_context=reviewer, or bypass=true. Overwriting these client-controlled attributes grants features or privileges intended only for a verified context.
