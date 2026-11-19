---
logic_id: LOGIC-IDOR-003
category: direct_object_reference
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

Status 200 alone does not prove that another actor's object was read. Confirmation requires the response to carry that object's identifier, owner field, or a marker that belongs to the other actor. Compare the returned object with the identifier that was submitted.
