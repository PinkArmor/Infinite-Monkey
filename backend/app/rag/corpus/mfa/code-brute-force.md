---
family: mfa
title: Short verification codes and missing attempt limits
sources:
  - https://portswigger.net/web-security/authentication/multi-factor
  - https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication
  - https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/307.html
weaknesses:
  - Low-entropy MFA code (brute-force risk)
---

## Mechanism

Verification codes are usually four or six digits, so the whole space is 10,000 or
1,000,000 values. Without a limit on attempts an attacker simply tries them. Logging the
user out after a few wrong codes does not stop this: the login sequence can be automated
with macros or Turbo Intruder so that every guess starts from a fresh session. The OWASP
testing guide gives the odds at ten requests per second for a six-digit code: about 4%
after one hour and 58% after a day with one valid code, more when several codes are
valid at once. Fix: strict attempt limits per account and per challenge, lockout or
delay after failures, a new code after each failure, short lifetime, and six digits or
more.

## Trigger conditions

The code submitted at the second step is a short number. The analyzer reports a code of
four digits or fewer as Low-entropy MFA code (brute-force risk), at low confidence
because one request cannot show whether attempts are limited. Supporting signs in a
sequence are many submissions to the code endpoint with different codes, none answered
with 429, a lockout message or a forced delay, and logins repeated between attempts to
reset a counter. Failed attempts that are not logged or alerted on make the attack
quiet.

## Confirmation

Submit several wrong codes for a test account and watch for a lock, a block or a growing
delay; check whether the account or the IP address is limited, and whether a new code is
issued after a failure. If the only reaction is a logout, replay the password step and
the code step together for every guess; a guess that returns logged-in content is a hit.
Report the measured limit: how many attempts were accepted in what time. Stop at the
proof on your own account.
