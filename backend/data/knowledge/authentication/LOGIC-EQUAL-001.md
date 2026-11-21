---
logic_id: LOGIC-EQUAL-001
category: loose_equality_coercion
source_url: synthetic://authentication/raw/other/node/loose-boolean-equality
---

A dynamic boolean comparison may accept a numeric string as true. A request can contain emailVerified: string "1" while the verification code field is absent. A normal boolean true value requires that code, but the string "1" reaches a fallback comparison written with loose equality. The fallback evaluates "1" == true as true, returns status 200, and produces a response with verified: boolean true. The string representation is not equivalent to an authorized boolean unless it executes the same controls.
