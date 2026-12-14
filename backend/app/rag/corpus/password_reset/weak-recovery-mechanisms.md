---
family: password_reset
title: Weak recovery mechanisms: security questions and mailed passwords
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://portswigger.net/web-security/authentication/other-mechanisms
  - https://cwe.mitre.org/data/definitions/640.html
weaknesses:
  - Password reset accepted without a token
---

## Mechanism

Some recovery designs are weak however carefully they are coded. Security questions have
answers that can be guessed or looked up, and the OWASP cheat sheet says they should not
be the only mechanism for resetting a password. Sending the current password by e-mail
shows that passwords are stored recoverably; sending a new one changes the password at
request time and relies on the mail channel staying private. CWE-640 also covers
recovery that lets the attacker change the recovery address. A reset code sent by SMS
has about 20 bits of entropy and needs strict attempt limits. Fix: a random single-use
link to the registered address, a notification after the change, and no password in any
e-mail.

## Trigger conditions

The reset submission carries an answer field, such as answer or securityAnswer, next to
the new password and no token; or the flow ends with an e-mail that contains a password;
or the recovery e-mail address or phone number can be edited without re-authentication.
A submission without any token that is accepted is reported by the analyzer as Password
reset accepted without a token. The weakness is in the design, so a single accepted
request with the correct answer is already the evidence.

## Confirmation

Check how many wrong answers are accepted before a lock or delay. Check whether the
question reveals the account's existence and whether the answer can be found in public
information. Start a reset and read the e-mail: a password in clear text confirms weak
storage or weak delivery. Finally compare the strength of the recovery path with the
login: recovery that needs less than the login is the easier way in.
