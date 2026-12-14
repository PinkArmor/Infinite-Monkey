# SQL Injection (error-based indicator) in productId (query) on GET /vulnerable/product

Report IM-SQLI-D07FB0B7 · Bug Bounty Report · Infinite Monkey

**Severity:** High · **Status:** Confirmed

| Field | Value |
|---|---|
| Severity | High |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-89 |
| Status | Confirmed. Confirmed by the control check of the active probe run. |
| Affected asset | http://127.0.0.1:9009 |
| Endpoint | GET /vulnerable/product?productId=1 |
| Vulnerable parameter | productId (query) |
| Vulnerability class | SQL Injection |

## Summary

A single quote appended to productId (query) produced a SQLite error that the baseline does not show. Probe #4 (TRUE condition) returned the baseline page (HTTP 200, similarity 1.00); probe #5 (FALSE condition) returned a different page (HTTP 404, similarity 0.08). The injected condition decides the response.

## Steps to reproduce

1. Start from the captured request: GET http://127.0.0.1:9009/vulnerable/product?productId=1
2. Send the probe request. Probe #2 (single quote) on productId (query): GET /vulnerable/product?productId=1%27 → HTTP 500; baseline HTTP 200.
3. Send the probe request. Probe #4 (TRUE condition (numeric)) on productId (query): GET /vulnerable/product?productId=1+AND+1%3D1 → HTTP 200; baseline HTTP 200.
4. Send the probe request. Probe #5 (FALSE condition (numeric)) on productId (query): GET /vulnerable/product?productId=1+AND+1%3D2 → HTTP 404; baseline HTTP 200.
5. Observe at query.productId: SQL payload [trailing-quote\]: 1'
6. Observe at response.body: SQLite error [SQLite\]: sqlite3.OperationalError: unrecognized token: "'"
7. Run the control check. Control #3 (doubled quote '') returned HTTP 500 and the request still fails; quote parity does not confirm injection here.
8. Run the control check. Probe #4 (TRUE condition) returned the baseline page (HTTP 200, similarity 1.00); probe #5 (FALSE condition) returned a different page (HTTP 404, similarity 0.08). The injected condition decides the response.

> The probe and control requests were sent by the tool and are listed under Evidence. Reproduce them yourself before submitting.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /vulnerable/product?productId=1 HTTP/1.1
Host: 127.0.0.1:9009
User-Agent: Mozilla/5.0

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8

<h1>Gift card</h1>
<p>Category: Gifts</p>
<p>Price: 25.0</p>
```

**Probe requests sent by the tool** (recorded by the backend during the test, not a raw capture)

```text
#1  GET /vulnerable/product?productId=1
    -> HTTP 200, 60 bytes; Baseline
#2  GET /vulnerable/product?productId=1%27
    -> HTTP 500, 49 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
#3  GET /vulnerable/product?productId=1%27%27
    -> HTTP 500, 49 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
#4  GET /vulnerable/product?productId=1+AND+1%3D1
    -> HTTP 200, 60 bytes; HTTP 200 (baseline 200); content matches baseline
#5  GET /vulnerable/product?productId=1+AND+1%3D2
    -> HTTP 404, 26 bytes; HTTP 404 (baseline 200); content differs from baseline (similarity 0.08)
```

## Impact

If the value reaches a SQL statement, an attacker may read or change data that the application's database account can access and, depending on the query, bypass checks built on it.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Use parameterized queries or prepared statements for every value that reaches SQL; never build queries by string concatenation. Apply least-privilege DB accounts and return generic error pages while logging details server-side.

## References

- [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
