---
family: mfa
title: MFA / 2FA logic flaws
sources:
  - https://portswigger.net/web-security/authentication/multi-factor
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/11-Testing_Multi-Factor_Authentication
  - https://cwe.mitre.org/data/definitions/287.html
---

## Skipping the second factor (partially authenticated session)

Many sites issue a session cookie as soon as the password is accepted and only
then redirect the user to the code page. If protected pages do not check that the
code step was completed, the attacker logs in with the password and browses
straight to an account page such as /my-account, never entering a code.
Evidence in one capture: the password step response sets a session cookie and
redirects to /login2 or a similar code page. Confirmation needs a second request:
the account page fetched with that cookie before the code is entered must be
refused. Fix: mark the session as partially authenticated and reject it on every
protected route until the code is verified.

## Account to verify chosen by the client

In flawed designs the password step stores the account that must enter a code in
a client-side cookie or form field, for example Set-Cookie: verify=wiener, and
the code step reads it back. An attacker who logged in as themselves changes the
value to the victim, asks the server to generate a code for that account and then
brute-forces it. Evidence: an account-like cookie (verify, user, account) set by
the password step, or an account field sent together with the code. Fix: keep the
pending account in server-side session state only.

## Code returned to the client

The one-time code must only travel through the second channel (SMS, e-mail,
authenticator app). A send-code API that echoes the generated code in JSON, a
hidden input pre-filled with the expected value, or a debug field disclosing the
code removes the second factor completely. Evidence: a response field named like
otp, mfa-code or verification_code that contains digits the client did not send.

## Brute-forcing short codes

Four- or six-digit codes have 10,000 or 1,000,000 values. Without per-challenge
attempt limits, lockout or code rotation, an attacker can try them all; PortSwigger
labs show this even when the login form logs the user out after two wrong codes,
by automating the whole login sequence. One capture cannot show rate limiting; it
can only show the code length. Fix: at least six digits, a small attempt budget
per challenge, invalidation after failures and short expiry.

## Client-side MFA state and response manipulation

Flags such as mfa_verified=true, 2fa_passed=1 or a JSON field "mfa_required":
false that the client sends back mean the server trusts the client to say the
second factor was done. Changing the flag or the verification response
({"success": false} to true) can skip MFA. Fix: track completion in the server
session and never read it from client input.

## Codes in URLs

Submitting the code with GET puts it in browser history, proxy and server logs and
Referer headers (CWE-598). Codes should be posted in the request body.
