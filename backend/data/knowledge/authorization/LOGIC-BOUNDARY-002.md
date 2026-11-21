---
logic_id: LOGIC-BOUNDARY-002
category: insufficient_object_boundary
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

Hiding a link or a button is not authorization. A direct request can still name another actor's object. The evidence is the response to that direct request, including the object identifier and owner marker, not the absence of a control in a page.
