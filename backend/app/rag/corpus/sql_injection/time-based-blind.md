---
family: sql_injection
title: Time-based blind SQL injection
sources:
  - https://portswigger.net/web-security/sql-injection/blind
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://owasp.org/www-community/attacks/Blind_SQL_Injection
weaknesses:
  - Injection confirmed by a time delay
---

## Mechanism

When the application handles errors quietly and its response does not depend on the
query result, the only channel left is time. The query runs synchronously, so an
injected sleep delays the HTTP response, and a condition that decides whether the sleep
runs turns the delay into a yes/no answer. Each engine has its own function:
pg_sleep(10) on PostgreSQL, SLEEP(10) on MySQL, WAITFOR DELAY '0:0:10' on Microsoft SQL
Server and dbms_pipe.receive_message(('a'),10) on Oracle. Timing is sensitive to
database load and network jitter, so one slow response proves nothing. Fix:
parameterised queries.

## Trigger conditions

The query is executed synchronously and nothing else in the response changes: the same
status, the same body, with or without quotes and conditions. In a captured request the
input carries one of the delay functions above or BENCHMARK (payload kind time-delay),
and the response time is several seconds above the same request without it. The sequence
analysis reports a slow and a fast capture of the same endpoint, and the active probe
reports its own measurement, as Injection confirmed by a time delay. If the query runs
asynchronously the response time does not move either, and only an out-of-band channel
can show the injection.

## Confirmation

Three requests are needed. The delay payload must be slow, the same payload with a zero
delay must answer in the normal time, and the delay payload sent again must be slow
again. PortSwigger's pair for SQL Server is '; IF (1=2) WAITFOR DELAY '0:0:10'-- (no
delay) against '; IF (1=1) WAITFOR DELAY '0:0:10'-- (delay). Conditional forms: SELECT
CASE WHEN (condition) THEN pg_sleep(10) ELSE pg_sleep(0) END on PostgreSQL, SELECT
IF(condition,SLEEP(10),'a') on MySQL. Place the sleep in a subquery or a separate
statement so that it runs once per statement; a sleep evaluated for every row of a large
table can hold the query for a very long time.
