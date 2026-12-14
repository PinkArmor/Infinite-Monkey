---
family: password_reset
title: Password reset poisoning through the Host header
sources:
  - https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/640.html
weaknesses:
  - Password reset link built from attacker-controlled host
  - Password reset poisoning via host header (unverified)
---

## Mechanism

A reset e-mail contains a link with a secret token. If the application builds that link
from the Host header of the incoming request, or from an override such as
X-Forwarded-Host, the attacker decides where the link points. They request a reset for
the victim's account with the header set to a domain they control. The victim receives a
genuine e-mail whose link carries the real token to the attacker's server, and the token
arrives there when the link is clicked or fetched by a mail scanner. The attacker then
uses it on the real site. When the link itself cannot be controlled, the header may
still inject markup into the e-mail, and a dangling-markup payload can leak its content.
Fix: build reset URLs from a configured origin or validate the host against a list of
trusted domains; never from the Host header.

## Trigger conditions

The request is the "forgot password" step: it names an account and carries no token. Its
Host header, or X-Forwarded-Host, X-Host, X-Forwarded-Server or Forwarded, names a host
other than the target, and the server accepts the request. The analyzer reports Password
reset poisoning via host header (unverified) at medium confidence, because the link
travels by e-mail and is not in the response. If the supplied host appears inside a
reset link in the response itself, it reports Password reset link built from
attacker-controlled host at high confidence. A foreign host on any other page, or in a
link that has nothing to do with the reset, is not this weakness.

## Confirmation

Request a reset for a test account you own with the header pointing at a host you
control, and read the e-mail: the link must use your host. Then confirm delivery: open
the link and check that the request with the token reaches your server. Finally use the
captured token on the real host to set a new password. If the Host header is rejected,
try the override headers one at a time, because a front end may validate Host and pass
the others through. Without access to the mailbox the finding stays unverified.
