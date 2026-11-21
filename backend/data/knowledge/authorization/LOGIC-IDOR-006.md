---
logic_id: LOGIC-IDOR-006
category: object_reference_discovery
source_url: https://medium.com/@cyb3rd1vvya/from-p4-to-p1-day-7-idor-and-broken-object-level-authorization-bola-in-bug-bounty-hunting-753591f3405a
---

Identifiers can be disclosed in profile pages, comments, messages, JavaScript, exported data, older API responses, redirect targets, or URLs for related objects. Predictable or disclosed identifiers make enumeration practical, but predictability is an impact amplifier rather than the root cause. If an identifier becomes available, the server still has to reject access to an object outside the current actor's scope.
