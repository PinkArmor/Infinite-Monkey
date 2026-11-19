---
logic_id: LOGIC-METHOD-001
category: method_authorization_mismatch
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

POST on a numeric report identifier can skip the ownership check that GET applies to the same report. Method override headers are absent: the POST method itself is the unchecked method. The response returns the report of another actor who has the same role. Every method that reads the report needs the same ownership check.
