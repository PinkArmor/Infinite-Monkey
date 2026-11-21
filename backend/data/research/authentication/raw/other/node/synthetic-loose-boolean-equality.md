---
title: "The Verification Code Was Optional: A Node.js Type Coercion Story"
tags:
  - nodejs
  - authentication
  - type-juggling
published: "2026-11-05"
synthetic: true
used_for: LOGIC-EQUAL-001
source_url: synthetic://authentication/raw/other/node/loose-boolean-equality
---

# The Verification Code Was Optional: A Node.js Type Coercion Story

> Synthetic local research write-up. The product and incident are fictional.

The endpoint looked like a normal email verification flow. A correct code plus the
claimed boolean state made the account verified. A false claim or a missing code was
rejected.

```http
POST /api/register/verify HTTP/1.1
Content-Type: application/json

{"email":"user@lab.test","emailVerified":true,"code":"123456"}
```

Then the boolean was replaced with a string:

```http
POST /api/register/verify HTTP/1.1
Content-Type: application/json

{"email":"user@lab.test","emailVerified":"1"}
```

The code was gone, but the result was still:

```json
{"status":"success","verified":true}
```

The normal branch used strict equality and checked the code. A fallback branch used
loose equality:

```javascript
if (body.emailVerified == true) {
  return success();
}
```

JavaScript evaluated `"1" == true` as true. The parser difference became an
authorization difference: one representation followed the full verification flow,
while the other bypassed its required step.

The fix is to bind and validate the field as one boolean type, then run the same code
check for every successful representation. A type mismatch cannot be allowed to select
a shorter authorization path.
