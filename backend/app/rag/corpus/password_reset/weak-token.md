---
family: password_reset
title: Weak, predictable or long-lived reset tokens
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://portswigger.net/web-security/authentication/other-mechanisms
  - https://cwe.mitre.org/data/definitions/640.html
weaknesses:
  - Low-entropy password reset token
---

## Mechanism

A reset token must be impossible to guess during its lifetime. The OWASP cheat sheet
requires a cryptographically secure random generator, enough length against brute force,
single use, expiry after an appropriate period and secure storage. The testing guide
gives at least 128 bits, or 32 hexadecimal characters, as a sufficient minimum, notes
that a six-digit code offers only about 20 bits, and warns against tokens derived from
known values such as md5 of the e-mail address. A link should rarely stay valid for more
than an hour and should expire once used. Fix: 128 random bits or more, stored hashed,
single use, short expiry, and attempt limits on the endpoint that checks it.

## Trigger conditions

The token in a reset link or submission is short or purely numeric: fewer than sixteen
characters, or eight digits or fewer. The analyzer reports Low-entropy password reset
token at low confidence, since one request shows the length but not whether guesses are
limited. Other signs need several samples: tokens that increase, tokens that repeat for
the same account, or tokens that decode to a timestamp or a user id. A long random token
that stays valid for days, or after it was used, is weak in a way that length does not
show.

## Confirmation

Request several resets for a test account and compare the tokens: common prefixes,
counters or encoded timestamps show predictability. Decode them as hex, base64 and JWT.
Submit wrong tokens in a row and note when the endpoint starts refusing. Use a token
twice, and use an older token after a newer one was issued. Report the length, the
character set and the number of wrong attempts that were accepted.
