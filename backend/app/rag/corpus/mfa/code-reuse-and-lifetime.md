---
family: mfa
title: Code reuse, lifetime and binding to the account
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
---

## Mechanism

A one-time code must be usable once, for a short time, by the account it was issued for.
The OWASP cheat sheet asks for a short time-to-live, single use, invalidation on
successful verification and a new code that overwrites the old one on resend. For
time-based codes it accepts the current time step and at most one previous step, and
rejects a code that was already accepted for that user even inside the window. A code
that survives its first use, several codes that are valid at once, or a code that works
for another account all weaken the second factor without any visible error.

## Trigger conditions

These properties do not show in one request. Signs across several requests are the same
code accepted twice, an old code accepted after a new one was requested, a code accepted
long after it was issued, or a code issued for one account accepted while another
account is being verified. A resend function with no limit also multiplies the number of
valid codes when old ones are not revoked, which raises the odds of guessing one.

## Confirmation

Accept a code, log out, and submit the same code again: acceptance means reuse. Request
a second code and submit the first: acceptance means codes are not revoked. Wait beyond
the stated lifetime and submit: acceptance means no expiry. Start a login as one test
account and submit a code issued to another: acceptance means codes are not bound to the
account. Each check needs only test accounts you own.
