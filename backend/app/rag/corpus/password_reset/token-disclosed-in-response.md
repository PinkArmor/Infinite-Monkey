---
family: password_reset
title: Reset token disclosed in the response
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://cwe.mitre.org/data/definitions/640.html
weaknesses:
  - Password reset token disclosed in response
---

## Mechanism

The reset token is the only proof that the requester controls the mailbox of the
account. If the response to the "forgot password" request already contains the token or
the complete reset link, anyone who can ask for a reset can take the account over
without reading the victim's e-mail. This happens when an API returns the object it just
created, when a debug field is left in, or when a single-page application is given the
link to display. The OWASP cheat sheet requires tokens to be sent only through the side
channel and stored securely on the server, preferably hashed. Fix: return the same
neutral message for every request and deliver the token by e-mail only.

## Trigger conditions

The request names an account on a reset endpoint and its response contains a field such
as resetToken, reset_link or token, or a URL that carries token=, key= or code=, whose
value the client did not send. The analyzer reports Password reset token disclosed in
response at high severity. A token the client itself submitted and the server echoes
back is not a disclosure. A CSRF token of the form is a different value, and so is a
session cookie; only a value usable in the reset link counts.

## Confirmation

Request a reset for a test account, take the token from the response and use it on the
reset form without opening the mailbox. If the new password is accepted, the takeover
needs nothing but the account name. Compare the value with the one in the e-mail to show
that it is the live token. Then request a reset for a second test account from a
different session to show that the token of any account is returned.
