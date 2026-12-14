# Potential SQL Injection (error-based indicator) on GET /product

Report IM-SQLI-15A09B05 · Technical Report · Infinite Monkey

**Severity:** High · **Status:** Potential finding

| Field | Value |
|---|---|
| Severity | High |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-89 |
| Status | Potential finding. Indicator from passive analysis of captured traffic. It has not been actively verified. |
| Affected asset | http://127.0.0.1:9000 |
| Endpoint | GET /product?productId=1' |
| Vulnerability class | SQL Injection |

## Summary

Giá trị đầu vào được đưa vào câu lệnh SQL.

## Steps to reproduce

1. Send the captured request: GET http://127.0.0.1:9000/product?productId=1'
2. Observe at response.body: Thông báo lỗi cơ sở dữ liệu: 数据库错误

> These steps restate the captured exchange. Confirm the behaviour before submitting.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /product?productId=1' HTTP/1.1
Host: 127.0.0.1:9000
User-Agent: Mozilla/5.0
Accept: */*

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 500 Error
Content-Type: text/html; charset=utf-8

Lỗi cú pháp SQL gần productId='1'' — データベースエラー 数据库错误
```

## Impact

If the value reaches a SQL statement, an attacker may read or change data that the application's database account can access and, depending on the query, bypass checks built on it.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Dùng truy vấn tham số hóa.

## Analysis methodology

Passive analysis of the captured transaction by the SQL Injection analyzer (backend analyzer mode: rule). The tool sent no request to the target for this finding.

## Verification method

None. The finding is an indicator from captured traffic and has not been verified by an active test.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Assessment confidence | 0.80 (assessment confidence, not exploit probability) |
| Evidence strength | Passive indicator only. |

## AI/RAG contribution

None for this result: the backend ran in rule mode.

## References

- [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
