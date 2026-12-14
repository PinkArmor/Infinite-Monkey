---
family: mfa
title: MFA completion decided by a client-controlled value
sources:
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://portswigger.net/web-security/authentication/securing
  - https://cwe.mitre.org/data/definitions/602.html
weaknesses:
  - MFA state controlled by client
---

## Mechanism

Whether the second factor was completed is security state and belongs on the server.
Some applications carry it in the request instead: a cookie or parameter such as
mfa_verified=true or 2fa_passed=1, or a JSON property like "mfa_required": false that
the client sends back. CWE-602 describes the pattern as client-side enforcement of
server-side security. Related intentional bypasses also exist: a debug request header,
or a trusted source address taken from X-Forwarded-For, that switches the second step
off. Fix: record completion in the server-side session, check it on every protected
route, and never read it from client input.

## Trigger conditions

An input of the request has a name that combines an MFA word with a state word, such as
mfa, 2fa, otp or two_factor with verified, passed, done, required, enabled or bypass,
and its value is boolean. The analyzer reports MFA state controlled by client. The flag
may travel in a cookie set by the server, which is as editable as any parameter. A
response field that the front end uses to decide whether to show the code page, for
example {"success": false}, has the same weakness when the server does not check again.

## Confirmation

Log in with the password of a test account, change the flag to its completed value
without submitting a code, and request a protected page. Logged-in content confirms that
the server trusts the flag. For a response-driven flow, intercept the verification
response, change the result to success and see whether later requests are accepted.
Compare with an untouched run, where the same page must be refused.
