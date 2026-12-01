---
logic_id: LOGIC-JWT-001
category: jwt_alg_none
source_url: https://portswigger.net/web-security/jwt#accepting-tokens-with-no-signature
---

A JSON Web Token header declares its signing algorithm in the alg field, including the special value none for unsecured tokens. When a server or JWT verification library fails to enforce an explicit algorithm allowlist, an attacker can change the header alg to none, modify payload claims such as sub or role, strip the signature bytes while keeping the trailing dot, and bypass signature verification entirely. The original signed token alone does not prove acceptance of unsigned tokens; active testing must submit an alg=none variant and compare authorization behavior against the baseline.
