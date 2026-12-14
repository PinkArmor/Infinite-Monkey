---
family: mfa
title: Second factor skipped: session issued after the password step
sources:
  - https://portswigger.net/web-security/authentication/multi-factor
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://portswigger.net/web-security/authentication/securing
  - https://cwe.mitre.org/data/definitions/287.html
weaknesses:
  - Session issued before second factor (verify enforcement)
---

## Mechanism

When login is split into a password step and a separate code step, the user is
effectively logged in as soon as the session is issued. Some sites create that session
when the password is accepted and never check that the code step was completed before
they serve logged-in pages. An attacker who knows the password then skips the second
step by requesting an account page directly. MFA can also be enforced on the main login
only and be missing on other paths: API endpoints, mobile endpoints, federated login or
debug functionality. Fix: keep the session partially authenticated until the code is
verified and check that state on every protected route.

## Trigger conditions

The response to the password step sets a session cookie and redirects to a code page
such as /login2, or returns a page that asks for a verification code. One captured
request and response shows only this precondition, so the analyzer reports it at low
confidence as Session issued before second factor (verify enforcement). The same session
cookie on a later request to /my-account or another logged-in page, answered with
account content and no code submission in between, is the bypass itself; the sequence
analysis of those two requests raises the finding to high confidence.

## Confirmation

Complete the password step with valid credentials and do not submit a code. With the
session cookie from that response, request a page that needs a logged-in user. Account
content confirms the bypass; a redirect back to the code step or to the login page shows
that the step is enforced. Repeat on the other login paths the application offers. A
session that already submitted a correct code is fully authenticated and proves nothing,
so use a fresh login for the test.
