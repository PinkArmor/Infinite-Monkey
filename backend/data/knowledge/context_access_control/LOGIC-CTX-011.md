---
logic_id: LOGIC-CTX-011
category: context_route_or_method_override
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema
---

Method-override headers such as X-HTTP-Method-Override, X-Method-Override, or _method parameters let callers tunnel state-changing POST, PUT, PATCH, or DELETE operations through a GET request that passes permissive read-only middleware checks. Authorization rules keyed only on HTTP method fail under method overriding.
