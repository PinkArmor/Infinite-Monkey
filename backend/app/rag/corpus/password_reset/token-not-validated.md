---
family: password_reset
title: New password accepted without a valid reset token
sources:
  - https://portswigger.net/web-security/authentication/other-mechanisms
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/640.html
weaknesses:
  - Password reset accepted without a token
---

## Mechanism

A reset flow has two checks: when the link is opened and when the new password is
submitted. Some sites validate the token only when the form is loaded and not again on
submission. An attacker opens the form from their own account, removes or empties the
token in the submission, and resets another user's password. The server should look the
token up on every submission and take the account from the stored token, which is linked
to one user and invalidated after use. Flows that have no token at all, and accept the
new password after a security answer sent in the same request, have the same weakness.
Fix: require a single-use token on submission, look it up server-side, and reject the
request when it is missing, unknown, used or expired.

## Trigger conditions

The request submits a new password on a reset endpoint. Its token field is present but
empty, or the request has no token field at all, and the response does not report a
failure: a success status, a redirect to the login page or a confirmation message. The
analyzer reports Password reset accepted without a token at high severity. A submission
that is refused with "invalid token" shows the check is working. A submission with a
normal-looking token says nothing about validation either way, so the empty-token
variant has to be sent before this can be reported.

## Confirmation

Use two test accounts. Request a reset for the first and open the link. Submit the new
password with the token removed or emptied; if it is accepted, the token is not checked.
Then confirm the impact by logging in with the new password. Where the flow uses a
security question, check whether the answer is verified by the server and whether
attempts are limited. Never run this against an account you do not own: the password
really changes.
