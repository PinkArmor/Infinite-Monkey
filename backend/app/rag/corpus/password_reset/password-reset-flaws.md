---
family: password_reset
title: Password reset and account recovery flaws
sources:
  - https://portswigger.net/web-security/authentication/other-mechanisms
  - https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/640.html
---

## Password reset poisoning through the Host header

Applications often build the reset link from the incoming Host header or from
X-Forwarded-Host, X-Host, X-Forwarded-Server or Forwarded. An attacker requests a
reset for the victim while pointing that header at a server they control; the
victim receives a genuine e-mail whose link carries the token to the attacker's
domain, and clicking it leaks the token. Evidence: a forgot-password request whose
Host or forwarding header differs from the target, accepted by the server; the
strongest evidence is the attacker host appearing in a link in the response.
Confirmation: check the link delivered to a test mailbox. Fix: build links from a
configured canonical origin and ignore client-supplied host headers.

## Dangling markup and port-based poisoning

When only the port part of Host is reflected, an attacker can inject markup after
the colon (Host: target:'<a href="//attacker/?) so that the rest of the e-mail,
including a new password or token, is sent to the attacker when an e-mail client
loads it. The same canonical-origin fix applies.

## Token not checked on submission

The final reset form usually posts the token, the new password twice and
sometimes the username. If the server only checks the token when the landing page
is loaded, or accepts an empty token, the attacker can delete the token value and
reset any account. Evidence: a submission with an empty token parameter that the
server accepts (redirect or success page). Fix: look up the token on every submit
and reject missing, unknown, used or expired tokens.

## Account chosen by the client on submission

Including username or email in the reset submission is dangerous when the server
resets that account instead of the one bound to the token. An attacker uses their
own valid token with the victim's username. Fix: derive the account only from the
stored token record.

## Token disclosure and weak tokens

Tokens must be long random values (at least 128 bits from a CSPRNG), single use,
short lived and sent only to the registered address. Returning the token or the
reset URL in the forgot-password response, using numeric or short tokens, or
tokens derived from the username or time all allow takeover. Tokens in URLs can
leak through the Referer header when the reset page loads third-party resources;
set Referrer-Policy: no-referrer on reset pages.

## User enumeration in recovery

The forgot-password endpoint should give the same response, status and timing
whether or not the account exists. Messages like "Invalid username" or "No account
with that e-mail" let attackers list valid users (CWE-204).

## Password change without the current password

A change-password form that does not require the current password lets anyone
holding a session (stolen cookie, XSS, CSRF) take over the account (CWE-620).
Changing the password should require re-authentication.
