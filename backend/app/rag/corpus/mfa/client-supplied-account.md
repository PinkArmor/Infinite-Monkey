---
family: mfa
title: Code step trusts a client-supplied account identifier
sources:
  - https://portswigger.net/web-security/authentication/multi-factor
  - https://portswigger.net/web-security/authentication/securing
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://cwe.mitre.org/data/definitions/287.html
weaknesses:
  - MFA step trusts client-supplied account identifier
---

## Mechanism

Flawed two-factor logic verifies a code without making sure that the user who completes
the second step is the one who completed the first. The typical design stores the
account that is logging in in a cookie or form field after the password step and reads
it back at the code step. PortSwigger's example sets Set-Cookie: account=carlos after
the first step and sends Cookie: account=carlos with the code. An attacker logs in with
their own credentials, changes the value to the victim's username and then only needs
the victim's code, which can be brute-forced. The password of the victim is never
needed. Fix: bind the pending challenge to the server-side session created by the first
factor and ignore account identifiers sent by the client.

## Trigger conditions

The password step answers with a cookie that names the account, such as account, verify,
user or username, or the code page and the code submission carry the account in a
cookie, a hidden field or a parameter next to the code. The analyzer reports MFA step
trusts client-supplied account identifier at medium confidence. A request that merely
opens the code page with another username is already part of the attack, because it
makes the server generate a code for that account. A value that is only displayed and is
not read by the server is harmless, which one transaction cannot tell.

## Confirmation

Log in with your own account up to the code step. Change the account value to a second
test account you control and request the code page; if a code is generated or delivered
for that account, the server trusts the value. Then submit the code of that second
account with the changed value: reaching its account page confirms the flaw. Wrong codes
answered differently for the two account values are a weaker sign of the same thing.
Test only against accounts you own.
