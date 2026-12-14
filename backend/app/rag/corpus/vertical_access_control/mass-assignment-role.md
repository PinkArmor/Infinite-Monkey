---
family: vertical_access_control
title: Role attribute set through an account update (mass assignment)
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
  - https://portswigger.net/web-security/access-control
  - https://cwe.mitre.org/data/definitions/915.html
weaknesses:
  - Role attribute accepted in account update (mass assignment)
  - Role attribute returned by account update (mass assignment candidate)
---

## Mechanism

Frameworks can bind the fields of a request directly onto an internal object. If the
user object has a role attribute and the binding is not restricted, a user who adds that
field to a registration or profile update sets their own role. The OWASP cheat sheet
describes it as attacker-controlled input initialising or updating fields the caller is
not authorised to change, with the example of a normal request extended by isAdmin=true.
The field is often discovered because the server returns the full object, role included,
in the response to an ordinary update. Fix: bind only an explicit allow-list of editable
fields or use a data transfer object that contains nothing else; block-lists are
fragile.

## Trigger conditions

A POST, PUT or PATCH to an account, profile, user, settings or registration endpoint
carries a role-like field in its body. The analyzer reports Role attribute accepted in
account update (mass assignment), at higher confidence when the update succeeds. When
the request has no such field but the response to the update returns one with a
privileged value, it reports Role attribute returned by account update (mass assignment
candidate). A role that the server assigns itself, such as "role": "customer" in a
registration response, is ordinary output and is not reported.

## Confirmation

Send the ordinary update and read the response for attributes the form does not show.
Resend the update with the role attribute added and set to a privileged value, for
example "roleid": 2 or "isAdmin": true. Then read the profile again: if the stored value
changed, the attribute is bound from the request. Finally open an administrative page
with the same session to show the effect. Restore the original role afterwards.
