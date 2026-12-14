---
family: password_reset
title: Reset or change request names the account in a client field
sources:
  - https://portswigger.net/web-security/authentication/other-mechanisms
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://cwe.mitre.org/data/definitions/640.html
  - https://cwe.mitre.org/data/definitions/620.html
weaknesses:
  - Password reset trusts client-supplied account identifier
---

## Mechanism

The account whose password is changed should come from the reset token or from the
logged-in session. When the request also carries a username, e-mail or user id and the
server uses that value, the token or session of one user changes the password of
another. The testing guide shows the pattern reset.php?userid=1&token=123456 and asks
whether the user id can be specified when the password is set. PortSwigger describes the
same flaw on password change pages: if the username is provided in a hidden field, an
attacker can edit it to target arbitrary users, which allows username enumeration and
brute-forcing of the current password. Fix: derive the account from the stored token or
the session and ignore identifiers in the submission.

## Trigger conditions

On a reset submission, an account identifier such as username, email or userid travels
next to the token and the new password. On a password change, the form carries the
username in a hidden field next to the current and new password. The analyzer reports
both as Password reset trusts client-supplied account identifier at medium confidence:
the field is visible, but one request cannot show whether the server reads it. On a
change form the response often distinguishes the cases, for example "Current password is
incorrect" against "New passwords do not match", which gives an attacker a password
oracle for any username.

## Confirmation

With two test accounts, obtain a valid token for the first and submit it with the
identifier of the second: if the second account's password changes, the server trusts
the field. On a change form, stay logged in as the first account, set the username to
the second, and submit a wrong current password with two different new passwords: a
message that depends on whether the current password was right, without a logout or a
lock, confirms that passwords of other accounts can be guessed through the form.
