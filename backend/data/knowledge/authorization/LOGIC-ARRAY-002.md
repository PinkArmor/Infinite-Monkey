---
logic_id: LOGIC-ARRAY-002
category: collection_parameter_bypass
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

Bracket syntax, a numeric index, or an object-shaped parameter can make a validator and a repository disagree. The validator may see one identifier while the repository iterates another. A parameter that looks like a single field but parses as a collection must be rejected or checked element by element.
