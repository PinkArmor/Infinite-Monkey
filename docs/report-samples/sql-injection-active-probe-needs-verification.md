# Potential SQL Injection (error-based indicator) in productId (query) on GET /product

Report IM-SQLI-725C27E2 · Bug Bounty Report · Infinite Monkey

**Severity:** High · **Status:** Needs verification

> Draft. This result is not confirmed; verify it before submitting it as a vulnerability report.

| Field | Value |
|---|---|
| Severity | High |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-89 |
| Status | Needs verification. Active probes produced this indicator, but no control check passed. Verify it before reporting. |
| Affected asset | http://127.0.0.1:9000 |
| Endpoint | GET /product?productId=1 |
| Vulnerable parameter | productId (query) |
| Vulnerability class | SQL Injection |

## Summary

A single quote appended to productId (query) produced a MySQL error that the baseline does not show. The controls did not confirm injection: Control #3 (doubled quote '') returned HTTP 500 and the request still fails; quote parity does not confirm injection here. TRUE/FALSE pair (numeric context, probes #4 and #5): the FALSE condition returned the same page as the TRUE condition. TRUE/FALSE pair (string context, probes #6 and #7): the TRUE condition did not return the baseline page (HTTP 500, similarity 0.00). Verify manually before reporting.

## Steps to reproduce

1. Start from the captured request: GET http://127.0.0.1:9000/product?productId=1
2. Send the probe request. Probe #2 (single quote) on productId (query): GET /product?productId=1%27 → HTTP 500; baseline HTTP 200.
3. Observe at query.productId: SQL payload [trailing-quote\]: 1'
4. Observe at response.body: MySQL error [MySQL\]: You have an error in your SQL syntax near productId='1'' (MySQL)
5. Run the control check. Control #3 (doubled quote '') returned HTTP 500 and the request still fails; quote parity does not confirm injection here.
6. Run the control check. TRUE/FALSE pair (numeric context, probes #4 and #5): the FALSE condition returned the same page as the TRUE condition.
7. Run the control check. TRUE/FALSE pair (string context, probes #6 and #7): the TRUE condition did not return the baseline page (HTTP 500, similarity 0.00).

> The probe and control requests were sent by the tool and are listed under Evidence. Reproduce them yourself before submitting.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /product?productId=1 HTTP/1.1
Host: 127.0.0.1:9000
User-Agent: Mozilla/5.0

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8

<h1>Product 1</h1>
```

**Probe requests sent by the tool** (recorded by the backend during the test, not a raw capture)

```text
#1  GET /product?productId=1
    -> HTTP 200, 18 bytes; Baseline
#2  GET /product?productId=1%27
    -> HTTP 500, 64 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
#3  GET /product?productId=1%27%27
    -> HTTP 500, 64 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
#4  GET /product?productId=1+AND+1%3D1
    -> HTTP 200, 26 bytes; HTTP 200 (baseline 200); content matches baseline
#5  GET /product?productId=1+AND+1%3D2
    -> HTTP 200, 26 bytes; HTTP 200 (baseline 200); content matches baseline
#6  GET /product?productId=1%27+AND+%271%27%3D%271
    -> HTTP 500, 64 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
#7  GET /product?productId=1%27+AND+%271%27%3D%272
    -> HTTP 500, 64 bytes; HTTP 500 (baseline 200); content differs from baseline (similarity 0.00)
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
