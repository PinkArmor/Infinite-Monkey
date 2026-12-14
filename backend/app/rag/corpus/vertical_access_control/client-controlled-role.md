---
family: vertical_access_control
title: Role or admin flag stored in a client-controlled value
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
weaknesses:
  - Privilege level controlled by client-supplied value
---

## Mechanism

Some applications decide the user's role at login and then keep it where the user can
edit it: a hidden field, a cookie or a preset query parameter. PortSwigger's examples
are /login/home.jsp?admin=true and /login/home.jsp?role=1. The testing guide shows a
hidden field profile with the value SysGuest and asks what happens when it is changed to
SysAdmin, and a privileged request POST /admin/addUser whose body carries role=3.
Because the server reads the role from the request, changing the value is all that is
needed to become an administrator. Fix: keep roles in the server-side session or the
database, check them on every privileged request, and never rely on client-side values.

## Trigger conditions

An input of the request is named like a role, for example role, roleid, admin, isAdmin,
user_type, access_level or privileges, and its value is a role word, a boolean or a
small number. The analyzer reports Privilege level controlled by client-supplied value:
at medium confidence when only the field is seen, and at high confidence when the value
is a privileged one such as true or admin and the same request is answered with an
administrative page. A role that the server only reports back and never reads is
harmless, which is why the plain observation needs the second step.

## Confirmation

Log in as an ordinary user and request an administrative page with the value unchanged:
it must be refused. Change the value to its privileged form, for example Admin=true or
role=admin, and repeat: an administrative page confirms that the server trusts it. Then
perform one harmless administrative action to show that the whole role is granted, not
only the page. If the value is signed or encrypted, check whether the signature is
verified by altering one character.
