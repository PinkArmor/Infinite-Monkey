---
logic_id: LOGIC-IDOR-007
category: object_state_mutation
source_url: no-dedicated-source
---

Read access does not cover the complete object boundary. Create, update, archive, and delete operations each need an ownership check against the referenced object or its parent. A success status is insufficient evidence: retrieve the object again or view it from the victim account to verify that the requested state actually changed.
