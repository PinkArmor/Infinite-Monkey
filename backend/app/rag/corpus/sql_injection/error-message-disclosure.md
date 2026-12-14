---
family: sql_injection
title: Database error message disclosure without injected input
sources:
  - https://cwe.mitre.org/data/definitions/209.html
  - https://cwe.mitre.org/data/definitions/89.html
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
weaknesses:
  - Database error message disclosure
---

## Mechanism

A response to an ordinary request that prints a database error is an information
disclosure weakness in its own right (CWE-209), not proof of injection. The message
tells an attacker which engine is used, often the table and column names, and sometimes
the whole statement, which shortens every later attack. CWE-89 lists minimal error
messages among its mitigations: an error shown to the user should not reveal the
structure of the SQL query. Fix: return a generic error page, keep the engine message in
server-side logs, and review the failing query for string concatenation.

## Trigger conditions

The response body contains an engine signature such as SQLSTATE, ORA-00933, "You have an
error in your SQL syntax", java.sql.SQLException, PDOException or
SequelizeDatabaseError, and no input of the request carries SQL syntax: no quote, no
boolean condition, no UNION, no comment. The analyzer reports this as Database error
message disclosure with CWE-209 and low severity. It deliberately does not say SQL
injection, because nothing in the request shows that user input reached the query. The
status code is often 500, but an error printed inside a 200 page counts the same.

## Confirmation

Send the same request again to see whether the error is permanent or was caused by
state. Then find out whether any input controls it: add a single quote to each parameter
in turn and compare. If one input makes the error appear and a doubled quote makes it
disappear, the finding becomes error-based SQL injection on that input. If the error is
there for every value, report disclosure only, quote the leaked text, and say that no
injectable input was identified.
