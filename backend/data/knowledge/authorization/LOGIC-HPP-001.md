---
logic_id: LOGIC-HPP-001
category: http_parameter_pollution
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

The same parameter name may appear more than once. An access-control component may authorize the first occurrence while the handler loads the last occurrence. Both occurrences are object references. Authorization has to cover the occurrence that the business operation actually uses.
