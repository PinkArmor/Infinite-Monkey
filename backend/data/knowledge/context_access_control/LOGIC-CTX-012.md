---
logic_id: LOGIC-CTX-012
category: context_route_or_method_override
source_url: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
---

Contextual access control filters bound to exact HTTP verbs or strict URL prefixes can be bypassed when the endpoint accepts alternate HTTP methods (GET instead of POST, HEAD/OPTIONS fallback, PUT instead of POST) or normalized path variations such as trailing slashes without re-evaluating authorization in the handler.
