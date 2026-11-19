---
logic_id: LOGIC-IDOR-004
category: redirect_body_leak
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

An error status or a redirect can still include another actor's object in the body or in the Location target. The authorization decision must be applied before the object is serialized. A denial page that echoes the foreign identifier and owner is still a disclosure.
