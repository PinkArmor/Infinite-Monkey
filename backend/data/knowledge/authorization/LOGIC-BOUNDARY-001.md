---
logic_id: LOGIC-BOUNDARY-001
category: insufficient_object_boundary
source_url: https://portswigger.net/web-security/access-control
---

An access decision needs an actor, an object, an identifier, and a boundary. The question is whether this actor may access this object. A handler that knows who the caller is but loads any identifier has not applied the boundary. Evidence is the submitted identifier together with an owner or marker that belongs to someone else.
