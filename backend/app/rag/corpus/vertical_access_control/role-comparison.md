---
family: vertical_access_control
title: Comparing the same request across roles
sources:
  - https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
  - https://portswigger.net/web-security/access-control
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
weaknesses:
  - Administrative function reachable with low-privileged session
---

## Mechanism

A missing role check is visible only by comparison: the same request must be accepted
for the privileged role and refused for the others. The testing guide describes the
procedure: register users for each role, keep one session per role, and for every
request change the session identifier and evaluate the responses. Its example deletes an
event with an administrator session and repeats the request with a customer session; if
the customer receives the same success message, the application is vulnerable. Tools
such as Autorize, AuthMatrix and ZAP's access control testing automate the replay. Fix:
least privilege and a check on every request, with tests that replay privileged requests
as lower roles.

## Trigger conditions

Two captures of the same endpoint, method and body exist, one sent with a low-privileged
session and one with a high-privileged session, and both are answered successfully with
administrative content: an admin page, or a list of several users' records. The sequence
analysis reports Administrative function reachable with low-privileged session at high
confidence. The roles are labels supplied by the tester; the tool does not verify them.
A public page that both roles may read, or two requests by the same administrator, are
not findings, and neither is a low-privileged request that is refused.

## Confirmation

Build a table of roles and functions, and for each privileged request replay it with the
session of every lower role and with no session. Compare status, body and effect.
Identical data or the same success message for a lower role confirms the missing check;
a denial, a login form or an empty result shows the check works. Keep both transactions
as evidence and state which accounts and roles were used.
