---
family: sql_injection
title: Boolean-based blind SQL injection (conditional responses)
sources:
  - https://portswigger.net/web-security/sql-injection/blind
  - https://owasp.org/www-community/attacks/Blind_SQL_Injection
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
weaknesses:
  - SQL Injection (boolean-based differential)
  - Injection confirmed by conditional responses
---

## Mechanism

In a blind injection the application returns neither the query results nor database
errors, but it still behaves differently depending on whether the query returned rows.
An injected condition that is true leaves the behaviour unchanged and a false one
changes it, so every request answers one yes/no question. Data is read one character at
a time by comparing a substring with a guess and halving the range each time. SUBSTRING
is called SUBSTR on Oracle. Fix: parameterised queries; the measures are the same as for
any other SQL injection.

## Trigger conditions

The response must differ between a true and a false condition. The textbook case is a
tracking cookie whose value is looked up in a table: the page shows a "Welcome back"
message only when the lookup returns a row. The difference can be a single line of a
long page, a different status code or a redirect. Nothing in one request and response
shows it, because each response looks normal on its own. The active probe reports it as
SQL Injection (boolean-based differential), and the sequence analysis of two captured
requests as Injection confirmed by conditional responses. A value that is only echoed
back, or a search that simply finds nothing for both variants, is not this.

## Confirmation

Send a pair that differs only in the truth of the condition: xyz' AND '1'='1 and xyz'
AND '1'='2 for a string, or 7 AND 1=1 and 7 AND 1=2 for a number. The true variant must
return the baseline page and the false variant a different one. When the difference is
small, repeat the pair with other constants and require the same two pages again, so
per-request noise such as tokens or adverts is ruled out. Avoid OR 1=1: if the value
reaches an UPDATE or DELETE it can change every row. Extraction then asks xyz' AND
SUBSTRING((SELECT Password FROM Users WHERE Username = 'Administrator'), 1, 1) > 'm and
narrows the range.
