---
family: sql_injection
title: Error-based SQL injection (visible database errors)
sources:
  - https://portswigger.net/web-security/sql-injection/blind
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://cwe.mitre.org/data/definitions/89.html
weaknesses:
  - SQL Injection (error-based indicator)
  - Possible SQL Injection (server error after SQL payload)
---

## Mechanism

A database error that reaches the response shows that the submitted value was parsed as
SQL syntax, and it can carry data. There are two forms. With verbose errors the attacker
makes the engine put query data into the message, for example by casting a string to an
integer: CAST((SELECT example_column FROM example_table) AS int) answers ERROR: invalid
input syntax for type integer: "Example data". With conditional errors a condition
decides whether the engine fails, for example a division by zero inside CASE WHEN, so a
visible failure answers one yes/no question. Fix: parameterised queries, and error pages
that do not reveal the statement or the engine.

## Trigger conditions

A single quote in a parameter, cookie or header is followed by engine wording in the
response: "Unterminated string literal started at position 52 in SQL SELECT * FROM
tracking WHERE id = '''", PostgreSQL "ERROR: syntax error at or near" or "unterminated
quoted string", MySQL "You have an error in your SQL syntax" or "XPATH syntax error",
Oracle "ORA-01756: quoted string not properly terminated", SQL Server "Unclosed
quotation mark after the character string" or "Conversion failed when converting the
varchar value". A payload plus such a signature is reported as SQL Injection
(error-based indicator). A payload followed only by HTTP 500, with no engine wording, is
the weaker Possible SQL Injection (server error after SQL payload): the failing layer is
not named.

## Confirmation

Quote parity is the control. One quote breaks the string literal and fails; two quotes
are an escaped quote, so the error disappears and a normal page returns. When the
failure is a bare 500 with no engine text, repeat it: three quotes must fail again and
four must pass again before the alternation counts. A conditional-error pair gives the
same proof without relying on wording: xyz' AND (SELECT CASE WHEN (1=2) THEN 1/0 ELSE
'a' END)='a returns normally and the same payload with (1=1) fails. Oracle needs
TO_CHAR(1/0) and FROM dual; PostgreSQL uses 1/(SELECT 0). An error that appears for
every value, with or without quotes, is not evidence of injection.
