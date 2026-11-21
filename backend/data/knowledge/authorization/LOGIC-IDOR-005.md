---
logic_id: LOGIC-IDOR-005
category: direct_object_reference
source_url: https://medium.com/@samadhanshimple/idor-hunting-techniques-every-bug-bounty-hunter-should-know-by-samadhan-shimple-ac30043f3251
---

An object reference can appear in a path segment, query value, form field, JSON property, filename, or undocumented parameter. The location is not the security property. The boundary is missing when the identified object is loaded for the current principal without checking that the principal owns or may access that object. Test equivalent identifier locations and representations, not only the obvious query parameter.
