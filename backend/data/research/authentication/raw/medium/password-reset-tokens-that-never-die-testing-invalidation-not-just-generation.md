---
title: 'Password Reset Tokens That Never Die: Testing Invalidation, Not Just Generation'
tags:
- Cybersecurity
- Security
- Bug Bounty
- Authentication
- Password Reset
- Pentesting
published: '2026-09-20'
free: true
author: Neel Chauhan
source_url: https://medium.com/@neel.chauhan09/password-reset-tokens-that-never-die-testing-invalidation-not-just-generation-7cb0aa5718be
freedium_url: https://freedium-mirror.cfd/https://medium.com/@neel.chauhan09/password-reset-tokens-that-never-die-testing-invalidation-not-just-generation-7cb0aa5718be
---

# Password Reset Tokens That Never Die: Testing Invalidation, Not Just Generation

*Published Sep 20, 2026 · 2 min read · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up.

**CWE-640:** Weak Password Recovery Mechanism
**CWE-613:** Insufficient Session Expiration
**CVSS 3.1:** 7.4 (High) — `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`

### Why this test is separate from token disclosure

Most testing of a forgot-password flow stops at "does the token work." A more complete test asks a second question: once a token has done its job, or has been superseded by a newer one, does it actually stop working? That's a token **invalidation** question, and it needs its own dedicated test sequence — generate multiple tokens on purpose and track which ones should logically be dead.

Two invalidation behaviors a well-built system should enforce:

1. Issuing a new token should invalidate any older, unused tokens for that account.
2. Successfully using any token to reset the password should invalidate every other outstanding token for that account.

### Step 1: Generate Token A, deliberately don't use it

```http
POST /api/auth/forgot-password HTTP/2
Content-Type: application/json

{"email":"<test-account>"}
```

```http
HTTP/2 200 OK

{
  "ok": true,
  "reset_link": "https://<target>/reset-password?token=<TOKEN_A>"
}
```

`TOKEN_A` is saved and deliberately left unused — simulating a user who requests a reset, gets distracted, and never clicks the link.

### Step 2: Generate Token B for the same account

```http
POST /api/auth/forgot-password HTTP/2
Content-Type: application/json

{"email":"<test-account>"}
```

```http
HTTP/2 200 OK

{
  "ok": true,
  "reset_link": "https://<target>/reset-password?token=<TOKEN_B>"
}
```

Two live tokens now exist for the same account, at least in theory. A correctly implemented system should already have invalidated `TOKEN_A` the moment `TOKEN_B` was issued.

### Step 3: Use Token B normally, like a real user would

```http
POST /api/auth/reset-password HTTP/2
Content-Type: application/json

{"token":"<TOKEN_B>","password":"NewPass_1!"}
```

```http
HTTP/2 200 OK

{ "ok": true, "message": "Password reset successful." }
```

Password successfully changed. On the happy path alone, everything looks correct here.

### Step 4: The real test — replay the earlier, unused token

The step most functional QA would never run, since the flow already "worked" in Step 3.

```http
POST /api/auth/reset-password HTTP/2
Content-Type: application/json

{"token":"<TOKEN_A>","password":"NewPass_2!"}
```

```http
HTTP/2 200 OK

{ "ok": true, "message": "Password reset successful." }
```

`TOKEN_A` still worked — generated before `TOKEN_B`, never used by anyone, and the account's password had already been changed through a completely different token in the meantime. It still reset the password a second time. **Neither** invalidation behavior was implemented.

The flow summarized (`POST /api/auth/reset-password` · CWE-640):

```text
TOKEN A — issued first, never clicked
  [Token A issued] --> [Token A sits unused] ---- no expiry check ---->

TOKEN B — issued second, used normally
  [Token B issued] --> [Token B used, password changed]

REPLAY: Token A, issued before Token B and never used
  POST /api/auth/reset-password  {"token":"<TOKEN_A>","password":"NewPass_2!"}
  200 OK  {"ok": true, "message": "Password reset successful."}

  Neither issuing Token B nor using it invalidated Token A.
```

### Why "it eventually expires" doesn't cover this

Every reset token has some expiration window, but that's a separate control from invalidation-on-use, and it doesn't substitute for it. A token sitting untouched in an old email, a shared inbox, synced browser history, or a proxy log doesn't become safer just because a newer link was issued afterward, or because the account owner already reset their password through a different link. It remains a fully functional credential for the account for as long as its raw expiry window allows — entirely disconnected from anything the account owner has done since.

**Scoping caveat from the author:** an unusually long token validity window was observed during testing (informally around a year), but this wasn't independently confirmed with an explicit server-side expiration test, so it wasn't reported as a standalone confirmed finding. The non-invalidation issue stands on its own regardless of the exact expiry — being precise about what was and wasn't independently verified is part of writing a report that holds up under scrutiny.

### Why this compounds other findings

Any token exposed through another channel — a phishing attempt, a compromised mailbox, a separate disclosure vulnerability — inherits this same weakness: it doesn't die when a new one is issued, and it doesn't die when the account's password actually changes. That turns a single leaked token into a standing, long-term access risk rather than a narrow, time-boxed one.
