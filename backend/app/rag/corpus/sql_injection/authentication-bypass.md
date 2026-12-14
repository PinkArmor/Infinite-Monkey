---
family: sql_injection
title: SQL injection in a login query (authentication bypass)
sources:
  - https://portswigger.net/web-security/sql-injection
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://cwe.mitre.org/data/definitions/89.html
---

## Mechanism

A login that builds its query by concatenation, such as SELECT * FROM users WHERE
username = '...' AND password = '...', can be altered so that the password check
disappears. A comment sequence cuts off the rest of the WHERE clause: the username
administrator'-- produces WHERE username = 'administrator'--' AND password = '' and logs
in as that user with any password. Conditions that are always true have the same effect
when they dominate the clause. Comment syntax differs by engine: -- on Oracle, -- and /*
*/ on Microsoft SQL Server and PostgreSQL, and on MySQL # or -- followed by a space.
Fix: parameterised queries for the credential lookup.

## Trigger conditions

The request goes to a login or authentication endpoint and its username or password
field carries a quote followed by a comment or a boolean condition (payload kinds
quote-comment and quote-boolean). The response shows a successful login without the
right password: a redirect to an account page, a new session cookie, or a logged-in
page. A failed attempt is as telling when the field is injectable: a single quote in the
username answers HTTP 500 where a wrong password normally answers "Invalid username or
password". With an error signature the analyzer reports SQL Injection (error-based
indicator); with a bare 500, Possible SQL Injection (server error after SQL payload).

## Confirmation

Compare two requests for the same username: a wrong password with no payload must fail,
and the comment payload must succeed. A safer control that changes no session state is
quote parity on the field: one quote fails, two quotes return the ordinary "invalid
credentials" page, three fail again and four pass again. A TRUE/FALSE condition pair
only works when the captured credentials were valid, because a failed login looks the
same for both. Do not use OR 1=1 on a login that might also update a last-login record,
and log out of any account entered this way.
