---
family: mfa
title: One-time code disclosed to the client
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://portswigger.net/web-security/authentication/multi-factor
weaknesses:
  - MFA code disclosed in response
---

## Mechanism

A one-time code proves possession of a second channel only if it travels through that
channel alone. The code is a secret: the OWASP cheat sheet requires that it is never
logged and never stored in long-term plain text. An endpoint that returns the generated
code to the browser, in a JSON field, a hidden input pre-filled with the expected value
or a debug property, gives the second factor to whoever holds the password. The second
step then adds nothing. Fix: deliver codes only by SMS, e-mail or an authenticator, and
never include them in a response.

## Trigger conditions

A response belonging to the login or code flow contains a field named like otp,
mfa-code, verification_code or security-code whose digits the client did not send in
that request. Typical places are the JSON answer of a "send code" call, a hidden form
field on the code page and verbose debugging output. The analyzer reports MFA code
disclosed in response at high severity. A response that merely echoes the code the user
just typed is not a disclosure, and a field with the same name outside an MFA flow, such
as an OAuth authorisation code, is something else.

## Confirmation

Start a login for a test account, read the value from the response and submit it at the
code step. If it is accepted, the second factor is bypassed for anyone who can trigger
the code. Check the code received through the real channel too: the same digits confirm
that the response carried the live code, not a placeholder. Ask for a new code and
verify that the old value stops working.
