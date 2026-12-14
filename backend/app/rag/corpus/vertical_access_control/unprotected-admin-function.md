---
family: vertical_access_control
title: Administrative function reachable without admin rights
sources:
  - https://portswigger.net/web-security/access-control
  - https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema
  - https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/285.html
weaknesses:
  - Administrative function reachable without admin credentials
---

## Mechanism

Vertical privilege escalation means a user reaches functions reserved for a more
privileged role. The simplest form is an administrative page that is not protected at
all: the link is shown only to administrators, but the server does not check who asks.
Any user, or a visitor with no session, gets the function by browsing to its URL.
Authorization checks that exist only in the user interface do not protect anything. The
OWASP cheat sheet asks for a deny-by-default stance and for permissions to be validated
on every request, on the server. Fix: require an authenticated administrative role on
every administrative route and API, and deny access unless it is explicitly granted.

## Trigger conditions

A request to a path with an administrative segment, such as /admin, /administrator-panel
or /manage, is answered with a normal page, not a login form and not a denial, although
it carries no credentials, or carries a token or role value of an ordinary user. The
analyzer reports Administrative function reachable without admin credentials. The same
weakness applies to a response that lists the records of several accounts from a path
with no administrative name: a directory of other users is administrative output
whatever the URL is called. A session cookie alone does not show which role the caller
has, so that case stays a hypothesis.

## Confirmation

Request the page three ways: with an administrator session, with an ordinary user's
session and with no session. The same content in all three confirms that no check
exists. Then show that the function works and is not only visible, by performing one
harmless administrative action as the ordinary user on test data. Forced browsing with a
wordlist finds further unlinked functions of the same kind.
