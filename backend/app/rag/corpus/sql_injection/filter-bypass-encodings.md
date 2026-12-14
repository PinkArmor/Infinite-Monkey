---
family: sql_injection
title: Filters, WAFs and encodings that hide a payload
sources:
  - https://portswigger.net/web-security/sql-injection
  - https://portswigger.net/web-security/sql-injection/cheat-sheet
  - https://cwe.mitre.org/data/definitions/89.html
---

## Mechanism

An injection can sit behind a filter that looks for SQL keywords in the raw request.
Such filters fail whenever the application decodes the value after the filter has seen
it. An XML body can carry characters as numeric references, so a keyword written as
&#x53;ELECT passes a filter that searches for SELECT and is decoded by the XML parser
before the query is built. JSON bodies offer \u escapes in the same way. Other evasions
keep the request text but change its shape: mixed case such as SeLeCT, inline comments
in place of spaces as in SELECT/**/username/**/FROM/**/users, and MySQL versioned
comments, where /*!SELECT*/ is executed. A filter is not a fix; only removing the
concatenation is.

## Trigger conditions

The plain payload is answered by the filter, not by the application: HTTP 403 or 406
with a short body such as "Attack detected", for any value that contains a quote, AND,
UNION, SELECT or a comment sequence, while ordinary values pass. The input travels in a
structured body, an XML element or a JSON string, where an alternative encoding exists.
Arithmetic on a numeric value, such as 2-1 answering like 1, may still get through and
hints that the value is evaluated by the database. A blocked probe must not be read as
"not vulnerable": it only shows that the probe never reached the query.

## Confirmation

Send the same condition pair in the encoding that only the body parser understands. If
the plain value 1 AND 1=1 is refused with 403 but the same text as XML character
references returns the baseline page, and 1 AND 1=2 in that encoding returns a different
one, the injection is confirmed behind the filter. Keep the refused request in the
evidence: it documents that a filter exists and that it does not protect the query.
Report the injection at full severity and note the bypass separately.
