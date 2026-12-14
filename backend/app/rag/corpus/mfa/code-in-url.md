---
family: mfa
title: Verification code sent in a URL
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://cwe.mitre.org/data/definitions/598.html
weaknesses:
  - MFA code sent in URL
---

## Mechanism

A code submitted with GET becomes part of the URL. URLs are stored in browser history,
proxy logs and web server logs, and can be sent to other sites in the Referer header.
CWE-598 covers sensitive values in GET query strings. A one-time code is short-lived,
which limits the damage, but codes that stay valid for minutes or can be reused turn a
logged URL into a second factor for someone else. Fix: submit codes in the body of a
POST request and keep them out of redirects.

## Trigger conditions

The code step is a request whose query string carries a parameter named like otp, code,
mfa-code or security_code. The analyzer reports MFA code sent in URL. A code in a "magic
link" sent by e-mail is a design choice with the same exposure. A parameter called code
on an OAuth callback is an authorisation code, not an MFA code, and is not part of this
weakness.

## Confirmation

No second request is needed: the request line is the evidence. To assess the impact,
check how long the code stays valid and whether it can be used twice, by replaying the
same URL after a successful login, and check whether the page behind it loads
third-party resources that would receive the URL as Referer.
