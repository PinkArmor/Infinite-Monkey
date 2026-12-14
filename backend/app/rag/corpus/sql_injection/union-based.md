---
family: sql_injection
title: UNION-based SQL injection
sources:
  - https://portswigger.net/web-security/sql-injection/union-attacks
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
---

## Mechanism

When the rows of a query are printed in the response, an attacker who controls part of
the statement can append a second SELECT with the UNION keyword and read rows from other
tables. UNION only works when both queries return the same number of columns and each
column pair has compatible types, so the attack has three steps: find the number of
columns, find a column that can hold text, then select the wanted data into that column.
Several values fit in one column through concatenation: 'foo'||'bar' on Oracle and
PostgreSQL, 'foo'+'bar' on Microsoft SQL Server, CONCAT('foo','bar') on MySQL. Root
cause: the value is concatenated into the statement. Fix: parameterised queries for
every data value.

## Trigger conditions

The application returns query results, for example a product list filtered by a category
parameter, and the injection point is usually a quoted string in a WHERE clause. In the
request the input carries UNION SELECT or ORDER BY syntax (payload kind union-select). A
wrong column count is visible: "The ORDER BY position number 3 is out of range of the
number of items in the select list", "All queries combined using a UNION, INTERSECT or
EXCEPT operator must have an equal number of expressions in their target lists", or a
type error such as "Conversion failed when converting the varchar value 'a' to data type
int". A successful UNION answers 200 with a normal-looking page and no error text, so
one request and response cannot show it; the analyzer reports SQL Injection (error-based
indicator) or Possible SQL Injection (server error after SQL payload) only for the
failing attempts.

## Confirmation

Count columns with ' ORDER BY 1--, ' ORDER BY 2-- and so on until an error appears, or
with ' UNION SELECT NULL--, adding one NULL at a time until the error disappears. NULL
is used because it converts to every common type. On Oracle every SELECT needs a table:
' UNION SELECT NULL FROM DUAL--. On MySQL the comment is -- followed by a space, or #.
Find a text column by putting a marker in one position at a time: ' UNION SELECT
'a',NULL,NULL--. The control is the marker itself: it appears in the page only for the
right column count and position, and not in the baseline response. Read data with '
UNION SELECT username, password FROM users--, or in one column with username || '~' ||
password.
