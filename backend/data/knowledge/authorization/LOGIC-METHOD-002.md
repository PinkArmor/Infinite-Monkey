---
logic_id: LOGIC-METHOD-002
category: method_override
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

A method-override header or a body field that names another method can be applied after the first authorization gate. The gate sees the original method. The dispatcher then runs the overridden method and its handler. If that handler does not repeat the ownership check, the caller reads another actor's object. The signal is an override header or an override field together with a foreign object identifier.
