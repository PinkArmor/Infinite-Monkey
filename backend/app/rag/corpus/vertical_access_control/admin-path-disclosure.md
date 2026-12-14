---
family: vertical_access_control
title: Administrative path disclosed to every visitor
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
weaknesses:
  - Administrative interface path disclosed
---

## Mechanism

Hiding an administrative URL is not access control. Unpredictable paths leak through the
files every visitor can read: robots.txt lists paths that crawlers should avoid, and
client-side scripts often contain the link that is shown only to administrators.
PortSwigger's example is a script that adds an admin link to the page when the user is
an administrator; the script, with the URL /administrator-panel-yb556 inside it, is
delivered to every user regardless of role. A wordlist can find predictable names such
as /admin as well. Fix: protect the function with a server-side role check; whether the
path is known must not matter.

## Trigger conditions

The response is robots.txt with a Disallow or Allow rule naming an administrative path,
or a page or script file whose JavaScript contains a string literal with such a path.
The analyzer reports Administrative interface path disclosed at low severity: the
disclosure alone is a hint, not an access control failure. Ordinary navigation links in
the HTML are not counted, because a visible link to /admin that leads to a login form
discloses nothing. The finding becomes serious only together with a missing check on the
disclosed path.

## Confirmation

Request the disclosed path with an ordinary user's session and without a session. An
administrative page in the response turns the hint into an unprotected administrative
function; a redirect to the login page or a 401 or 403 shows that the path is protected
and the disclosure is informational. Record where the path was found, with the line of
the script or of robots.txt.
