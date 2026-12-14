---
family: sql_injection
title: Database fingerprinting and metadata extraction
sources:
  - https://portswigger.net/web-security/sql-injection/examining-the-database
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://owasp.org/www-community/attacks/Blind_SQL_Injection
---

## Mechanism

After an injection point is confirmed, the next questions are which engine runs behind
it and what it contains. Engines answer different version queries, so the query that
works also identifies the engine: SELECT @@version on Microsoft SQL Server and MySQL,
SELECT version() on PostgreSQL, SELECT banner FROM v$version on Oracle. Most engines
except Oracle expose an information schema: information_schema.tables lists tables and
information_schema.columns lists columns. Oracle uses all_tables and all_tab_columns,
with identifiers stored in upper case. Least privilege limits what an application
account can read from the metadata, but the fix is still parameterised queries.

## Trigger conditions

Any working channel can carry metadata: a UNION that prints it, an error that quotes it,
or a blind condition that tests it character by character. In captured traffic the
payload names @@version, version(), v$version, information_schema or all_tables. The
response of a successful attempt contains a version banner, such as "Microsoft SQL
Server 2016 (SP2)", or table names such as Products, Users and Feedback. Without the
payload result, the engine can still be guessed from its error wording or from which
syntax it accepts: || or + for concatenation, -- or # for comments, pg_sleep or SLEEP
for delays.

## Confirmation

Fingerprint before extracting: send one version query per engine through the confirmed
channel and keep the one that answers. Then list tables, for example ' UNION SELECT
table_name, NULL FROM information_schema.tables--, and the columns of the interesting
table with SELECT column_name FROM information_schema.columns WHERE table_name =
'Users'. On Oracle the same step is SELECT table_name FROM all_tables and SELECT
column_name FROM all_tab_columns WHERE table_name = 'USERS'. The control is that the
listed names are usable: a query against a listed table and column returns data. In a
report, stop at the proof of access and do not dump user records.
