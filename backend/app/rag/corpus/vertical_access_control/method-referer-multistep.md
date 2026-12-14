---
family: vertical_access_control
title: Controls tied to method, Referer or workflow step
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
weaknesses:
  - Access control bypass confirmed by a refused control request
---

## Mechanism

Three related flaws attach the check to the shape of a request instead of to the
caller's privilege. A rule may restrict a URL for one HTTP method only, so the same
action sent with GET or another method is not covered. A sub-page may trust the Referer
header to show that the user came from the administrative page, a header the client
controls completely. And a multi-step action may protect its first steps but not the
last, assuming that nobody reaches the final request without passing the earlier ones.
In each case an ordinary user who sends exactly the right request performs the
administrative action. Fix: check the caller's privilege in the handler of every method
and every step, and ignore request-shaped hints.

## Trigger conditions

The same session is refused on an administrative action and accepted on the same path
after a small change: POST became GET, a Referer naming the administrative page was
added, or a confirmation parameter of a later step such as confirmed=true was supplied.
One request alone shows only an ordinary success or an ordinary refusal, so nothing is
reported from a single transaction. The sequence analysis of the two requests reports
Access control bypass confirmed by a refused control request at high confidence, naming
what changed between them.

## Confirmation

Capture the administrative action with an administrator session, then replay it with an
ordinary user's session: this is the control and must be refused. Replay it again with
one change at a time: another method with the parameters moved to the query string; the
Referer of the administrative page; the final step of the workflow sent directly. An
accepted variant next to the refused control confirms the bypass. Verify the effect in
the application, for example the changed role of a test user, and undo it.
