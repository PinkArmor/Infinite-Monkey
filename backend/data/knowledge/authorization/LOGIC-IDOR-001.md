---
logic_id: LOGIC-IDOR-001
category: direct_object_reference
source_url: https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
---

A server may take an object identifier from the path, query, or body and load that object directly. If the lookup is not scoped to the current principal, changing the identifier returns another actor's object. The defect is the missing ownership predicate on the query, not the name of the resource. A successful read is shown by the response containing the other object's identifier and owner marker.
