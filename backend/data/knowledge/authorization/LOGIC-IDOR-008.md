---
logic_id: LOGIC-IDOR-008
category: nested_object_boundary
source_url: no-dedicated-source
---

A nested path contains multiple object references: a parent followed by a child. The nested object boundary requires both references to receive ownership checks. A handler may authorize the parent but trust the client-supplied child identifier, even when that child belongs to another actor or parent. Validate the parent relationship and the child object itself. The response must carry the foreign child identifier or marker.
