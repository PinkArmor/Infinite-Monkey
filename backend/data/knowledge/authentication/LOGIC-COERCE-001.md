---
logic_id: LOGIC-COERCE-001
category: scalar_type_coercion
source_url: synthetic://authentication/raw/other/java/jackson-scalar-coercion
---

A request validator may inspect the raw scalar type while a later binder converts a string into a number. A field with amount: string "0" avoids a validator branch that rejects numeric zero. The binder then converts it to amount: number 0, returns status 200, and produces an approved payment state. The signal is a string scalar in the request and the corresponding number in a successful response. Security validation must run on the same bound representation that the business operation uses.
