---
family: password_reset
title: Password change without the current password
sources:
  - https://cwe.mitre.org/data/definitions/620.html
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://portswigger.net/web-security/authentication/other-mechanisms
weaknesses:
  - Password change without current password
---

## Mechanism

Changing a password is as sensitive as logging in, so the request should prove that the
person at the keyboard knows the current password. CWE-620 describes the weakness: the
product sets a new password without requiring the original one or another form of
authentication. A stolen session, a cross-site request forgery or an unattended browser
is then enough to lock the owner out and keep the account. The testing guide asks
whether the user is required to re-authenticate and expects the change flow to be at
least as strong as the normal login. Fix: require the current password, or a fresh
re-authentication, for every password change, and protect the request against CSRF.

## Trigger conditions

A request on a password change endpoint, not a reset, carries the new password, and
usually its confirmation, but no field for the current password and no reset token. The
analyzer reports Password change without current password at medium confidence. A reset
submission is different: there the token replaces the current password. A change form
that does include the current password is not reported here, even though the server may
still fail to check it.

## Confirmation

Log in to a test account and submit the change request as captured: if the password
changes, knowledge of the current password is not required. Where the field exists,
resubmit with a wrong current password and with the field removed, to see whether the
server checks it at all. Then test the practical route: send the same request from
another origin or with only the session cookie, as a forged request would.
