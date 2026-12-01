---
logic_id: LOGIC-JWT-004
category: jwt_unverified_signature
source_url: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
---

Parsing a JWT without enforcing signature validation allows any client holding a valid token structure to forge claims. Calling decode-only APIs or catching verification exceptions without rejecting the request breaks authentication integrity. Confirming this flaw requires comparing an authorized baseline response against a request carrying modified payload claims and an invalid or stripped signature.
