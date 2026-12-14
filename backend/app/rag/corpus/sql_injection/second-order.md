---
family: sql_injection
title: Second-order (stored) SQL injection
sources:
  - https://portswigger.net/web-security/sql-injection
  - https://portswigger.net/kb/issues/00100210_sql-injection-second-order
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
---

## Mechanism

In a second-order injection the application takes input from one request, stores it,
usually in the database, and nothing goes wrong at that point. Later a different request
or function reads the stored value and concatenates it into a SQL statement, because
data that comes from the database is wrongly treated as trusted. Escaping at storage
time does not help: a quote doubled on insert is stored as a single quote and returns in
its original form when the value is reused. Fix: parameterise every variable item of
every query, including values read back from storage; quote doubling and stored
procedures alone are not sufficient.

## Trigger conditions

The application stores a user-supplied value such as a username, a display name or an
address, and another function later uses it in a query: a profile page, a report, a
password change that looks the account up by the stored name. The submission itself
shows nothing unusual, so the request that carries the payload and the response that
shows the effect are different transactions, often on different endpoints. The effect
appears where the value is read: a database error, changed data or injected results. An
analyzer that reads one request and response cannot link the two; the tester has to
remember which stored value was planted.

## Confirmation

Plant a probe value through the storing function, then trigger the function that reads
it and apply the usual controls at that second point. A stored single quote that makes
the reading page fail, while a stored doubled quote does not, follows quote parity. A
stored TRUE condition and a stored FALSE condition that make the reading page differ are
a boolean pair. Use a distinct marker per attempt so the effect can be attributed, and
restore the stored value afterwards. Report both locations: where the value enters and
where the query is built.
