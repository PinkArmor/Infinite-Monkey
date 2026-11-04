---
family: sql_injection
title: SQL injection indicators and confirmation
sources:
  - https://portswigger.net/web-security/sql-injection
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.1-Testing_for_Oracle
  - https://cwe.mitre.org/data/definitions/89.html
  - https://cwe.mitre.org/data/definitions/209.html
---

## Error-based SQL injection indicator

SQL injection occurs when untrusted input changes the structure of a SQL query. Strong
passive evidence in one capture combines SQL syntax in an input, such as a quote,
UNION SELECT, boolean condition or stacked statement, with a recognizable DBMS parser
or driver error in the response. This supports a high-confidence error-based indicator,
but a controlled boolean, UNION or equivalent probe should still confirm the behavior.
Fix every affected query with parameterized statements and avoid exposing DB errors.

## Server error after a SQL payload

A generic HTTP 5xx response after a SQL metacharacter or time-delay string is only a
candidate. The failure might come from input validation, an upstream timeout or an
unrelated exception. Evidence is the exact input location, the payload family and the
status code. Confirmation needs a benign baseline and paired true/false or delayed and
non-delayed requests. Do not claim blind or time-based SQL injection from one response.

## Database error message disclosure

DBMS and driver messages such as SQLSTATE, ORA codes, PostgreSQL syntax errors,
SqlException or sqlite3 OperationalError disclose implementation and query details.
Without a SQL payload in the same request this is information exposure, not proof of
injection. Return generic errors to clients, retain diagnostic detail only in protected
server logs and review the failing query for unsafe concatenation.

## Boolean and time-based confirmation

Blind SQL injection requires comparison across requests. Boolean testing uses paired
conditions that differ only in truth value and checks for a stable response difference.
Time-based testing compares repeated control and delay payloads while accounting for
network variance. A single transaction cannot establish the differential, so the
analyzer should preserve the hypothesis and request a controlled follow-up rather than
raising confidence from payload text alone.

## UNION and stacked-query testing

UNION testing first determines the column count and compatible data types, then proves
that attacker-controlled query output reaches the response. Stacked queries depend on
the DBMS and driver allowing multiple statements. Both techniques can alter data or
availability, so use bounded probes only on authorized labs. Parameterized queries and
least-privilege database accounts reduce the impact.
