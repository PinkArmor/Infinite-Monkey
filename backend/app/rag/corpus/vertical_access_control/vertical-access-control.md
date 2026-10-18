---
family: vertical_access_control
title: Vertical access control and privilege escalation
sources:
  - https://portswigger.net/web-security/access-control
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/03-Testing_for_Privilege_Escalation
  - https://owasp.org/Top10/A01_2021-Broken_Access_Control/
  - https://cwe.mitre.org/data/definitions/285.html
---

## Unprotected administrative functionality

Vertical access control decides which roles may use which functions. The simplest
failure is an admin page with no role check at all: anyone who knows the URL can
use it. The URL may be listed in robots.txt or revealed by client-side JavaScript
that only shows the admin link to admins; hiding a URL is not access control.
Evidence: an admin path served (2xx, admin content) to a request with no admin
credential; admin paths disclosed in robots.txt or scripts. Fix: deny by default
and check the role server-side on every administrative route.

## Role carried in client-controlled data

Some applications record the role at login in a cookie (Admin=false), a hidden
field or a query parameter (?role=user) and trust it later. Changing the value to
true or admin grants admin functions. Evidence: a role-like cookie or parameter;
confirmed when a privileged value obtains an admin page. Fix: keep roles in the
server-side session or database.

## Mass assignment of role attributes

Profile or account update endpoints that bind every JSON field to the user object
let a user add "roleid": 2 or "isAdmin": true to an ordinary update. A response
that returns the role attribute after an update is a strong hint to try it.
Fix: bind only an allow-list of editable fields (CWE-915).

## URL-based bypass with override headers

When a front-end proxy blocks /admin by URL but the back-end framework routes on
X-Original-URL or X-Rewrite-URL, sending GET / with X-Original-URL: /admin reaches
the admin page. Evidence: an admin path named in such a header and served. Fix:
strip these headers at the edge and enforce access control in the application.

## Method-based and Referer-based checks

Access rules applied only to one HTTP method (POST /admin-roles) can be bypassed
with another (GET), and checks that rely on the Referer header can be bypassed by
forging it. These need a comparison between requests and cannot be confirmed from
one capture.

## Multi-step processes

Admin workflows with several steps sometimes protect the first steps but not the
final confirmation request, which can be sent directly by a low-privileged user.
Testing requires replaying the last step with a low-privileged session.

## Testing approach

Capture admin requests with a high-privileged account, replay them with a
low-privileged and an anonymous session, and compare responses. Any admin action
that succeeds for the low-privileged session is a vertical privilege escalation
(CWE-269, CWE-285).
