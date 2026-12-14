---
family: vertical_access_control
title: URL-matching discrepancies between router and access rule
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
---

## Mechanism

An access rule written for one spelling of a path protects only that spelling, while the
router may accept others for the same endpoint. PortSwigger lists three cases. A router
that ignores case maps /ADMIN/DELETEUSER to /admin/deleteUser. Spring's
useSuffixPatternMatch option, enabled by default before version 5.3, lets
/admin/deleteUser.anything match the same handler. And some systems treat
/admin/deleteUser and /admin/deleteUser/ as the same endpoint while the rule does not.
Checks based on partial matches such as startswith or contains invite the same problem.
Fix: validate permissions inside the handler, where the route is already resolved, not
on the raw URL.

## Trigger conditions

A request for the canonical administrative path is refused, and a request for a variant
of it, with changed case, an added extension or a trailing slash, is served. No field of
a single request shows this; it appears as a refused and an accepted request for what is
the same function. Because the paths differ, a comparison that requires identical paths
does not pair them, and the tester has to point the pair out. Encoded variants of the
path, such as a doubled slash or percent-encoded characters, belong to the same family.

## Confirmation

Take a path that is refused for an ordinary user and request it in changed forms: upper
case, a suffix such as .anything or .json, a trailing slash, a doubled slash. A variant
that returns the administrative content while the canonical path is refused confirms the
discrepancy. Check with an administrator session that the variant really reaches the
same function. Report the refused and the accepted path together.
