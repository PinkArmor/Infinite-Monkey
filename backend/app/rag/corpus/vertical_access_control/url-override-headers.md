---
family: vertical_access_control
title: Access control bypassed with a URL override header
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
weaknesses:
  - Access control bypass via URL override header (unverified)
---

## Mechanism

A front-end component may enforce access rules on the URL of the request, for example a
rule that denies /admin to external clients, while the application behind it routes on a
different value. Some frameworks support the non-standard headers X-Original-URL and
X-Rewrite-URL, which override the path of the request line. A request for an allowed
path, with the protected path in the header, passes the front-end rule and is routed to
the protected function: POST / with X-Original-URL: /admin/deleteUser. Parameters stay
in the real query string. Fix: strip these headers at the edge and enforce access
control in the application on the path that is actually routed, not in one component
only.

## Trigger conditions

The request line names an unrestricted path such as /, and the request carries
X-Original-URL or X-Rewrite-URL naming an administrative path. The response is an
administrative page, not the page of the request line and not a block. The analyzer
reports Access control bypass via URL override header (unverified) at medium confidence.
It stays unverified until the direct request for the same path is shown to be refused,
because an application that serves the page to everybody has a different weakness, an
unprotected function.

## Confirmation

First detect support for the header: request / with X-Original-URL: /donotexist1 and
then with X-Rewrite-URL: /donotexist2. A "not found" response shows that the header is
used for routing. Then request the protected path directly, which must be refused, and
request an allowed path with the header set to the protected path, which must be served.
The refused and the accepted request together are the proof. Addresses in
X-Forwarded-For and similar headers bypass a different rule, one that trusts the client
address.
