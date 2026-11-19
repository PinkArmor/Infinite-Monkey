---
logic_id: LOGIC-ARRAY-001
category: collection_parameter_bypass
source_url: https://portswigger.net/web-security/access-control
---

A check written for one scalar identifier may receive a collection. One layer reads the first element and authorizes that object. A later lookup reads the last element and loads a different object. The two layers must use the same element, and every element must be owned by the caller.
