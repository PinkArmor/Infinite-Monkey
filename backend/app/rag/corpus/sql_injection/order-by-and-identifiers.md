---
family: sql_injection
title: Injection in ORDER BY, LIMIT and identifier positions
sources:
  - https://portswigger.net/web-security/sql-injection
  - https://portswigger.net/web-security/sql-injection/union-attacks
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
  - https://cwe.mitre.org/data/definitions/89.html
---

## Mechanism

Bind parameters protect data values only. The ORDER BY clause, table names and column
names are part of the structure of the statement and cannot be bound, so applications
that let the user choose a sort column, a sort direction or a table often concatenate
that choice into the query. LIMIT and OFFSET values are numbers and are frequently
concatenated for the same reason. PortSwigger lists the ORDER BY clause and table or
column names among the places where SQL injection occurs. Fix: map the user's choice to
a fixed set of application-owned values, for example a switch that turns "room" into
roomTable and rejects anything else, and map a requested direction to the literals ASC
or DESC. Quoting an identifier protects the syntax but does not restrict which table is
selected.

## Trigger conditions

A parameter named like sort, order, orderby, column, dir, limit or offset changes the
order or the number of rows in the response. Its value is a column name, a column index
or a keyword instead of user data. Typical signs after tampering are a changed row
order, a different number of results, or an error such as "The ORDER BY position number
3 is out of range of the number of items in the select list". Quote-based tests often do
nothing here, because the value is not inside a string literal: a quote simply breaks
the statement for every variant, and a doubled quote does not repair it.

## Confirmation

Use the position itself as the oracle. Sorting by column index 1, then 2, then 3 must
reorder the rows until an index past the last column fails; that failure at a specific
index is evidence that the value is used as SQL. Switching ASC and DESC must reverse the
order. For a blind case, a conditional expression in the ORDER BY position, such as
(CASE WHEN (1=1) THEN name ELSE price END) against the same with (1=2), gives two
different orders. For LIMIT, an arithmetic expression such as 2-1 that behaves like 1
shows the value is evaluated rather than parsed as a plain number.
