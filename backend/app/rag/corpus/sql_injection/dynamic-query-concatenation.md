---
family: sql_injection
title: Root cause and detection: queries built by concatenation
sources:
  - https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
  - https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
  - https://portswigger.net/web-security/sql-injection
  - https://cwe.mitre.org/data/definitions/89.html
---

## Mechanism

SQL injection exists wherever untrusted data becomes part of the SQL text. The untrusted
data need not come from a form field: it can arrive in a header, a cookie, a JSON or XML
body, a third-party API, or the database itself. The impact depends on the privileges of
the database account and ranges from reading and changing data to administrative
operations and, on some engines, file access or command execution. OWASP ranks the
defences: parameterised queries first, allow-list validation for the parts that cannot
be bound, and manual escaping as strongly discouraged. Least privilege, views and input
validation are additional layers; stored procedures do not help when they build SQL
dynamically inside, and a web application firewall is rated as only a moderate
mitigation by CWE-89.

## Trigger conditions

Every entry point is a candidate, including the ones a browser never shows: tracking
cookies, User-Agent and Referer headers, hidden fields. PortSwigger's manual detection
list is: a single quote, looking for errors or anomalies; SQL syntax that evaluates to
the original value and to a different value, looking for systematic differences; boolean
conditions such as OR 1=1 and OR 1=2; payloads that cause a time delay; and out-of-band
payloads. A clean request with no payload gives a passive analyzer nothing to read, so
the first probes must be sent by the tester or by the active probe.

## Confirmation

Escalate from the cheapest signal. A single quote that produces an engine error and a
doubled quote that removes it confirm string concatenation. If no error is shown, a
TRUE/FALSE condition pair confirms through the content, and if the content never
changes, a delay payload with a zero-delay control confirms through time. Each step
keeps a control request, because a lone error, a lone difference or a lone slow response
can have other causes. In code review, check that every variable item is bound through
the database API, for example PreparedStatement with setString in Java, and that
identifiers and sort directions come from a fixed mapping.
