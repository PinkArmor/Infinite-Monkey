---
family: password_reset
title: Account enumeration through the reset function
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://portswigger.net/web-security/authentication/securing
weaknesses:
  - Account enumeration via password reset response
---

## Mechanism

A reset form that answers differently for existing and unknown accounts tells an
attacker which usernames or e-mail addresses are registered. The list is then used for
password guessing, credential stuffing and phishing. The difference can be the message,
the status code or the time the response takes, because sending an e-mail is slower than
doing nothing. The OWASP cheat sheet requires a consistent message for existent and
non-existent accounts and responses that return in a consistent amount of time. Fix: one
neutral message and status for every request, the same work on both paths, and rate
limiting per account and per client.

## Trigger conditions

The "forgot password" response to an unknown identifier says so: "no such user",
"account not found", "e-mail does not exist", "invalid username". The analyzer reports
Account enumeration via password reset response at low severity. One response is enough
for the message variant, because the wording itself states that the account is unknown.
Differences in status code or timing need a second request for a known account. A
message that says "if the account exists, an e-mail has been sent" is the correct
behaviour.

## Confirmation

Submit the form for an account you know exists and for a random identifier, and compare
status, body and response time over several repetitions. A stable difference in any of
the three confirms enumeration. Check whether the endpoint limits requests: without a
limit the whole user list can be tested. Report the two responses side by side.
