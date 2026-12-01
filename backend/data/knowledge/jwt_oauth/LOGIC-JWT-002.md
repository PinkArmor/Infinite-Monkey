---
logic_id: LOGIC-JWT-002
category: jwt_alg_none
source_url: https://datatracker.ietf.org/doc/html/rfc8725#section-3.1
---

Case variations of the none algorithm such as None, NONE, or nOnE can bypass naive string blacklists that only reject exact lowercase none. RFC 8725 recommends restricting verification to explicitly configured algorithms per key rather than trusting the token header's alg value. Seeing an alg header in a captured JWT only indicates JWT usage and is not proof that unsigned tokens are accepted.
