# Execution log: Potential SQL Injection (error-based indicator) in productId (query) on GET /product

Report IM-SQLI-C418866A · Execution Log · Infinite Monkey

> Diagnostic record of what the tool did. It is not a vulnerability report.

## Run summary

| Field | Value |
|---|---|
| Job status | Completed |
| Verification | Potential finding |
| Backend analyzer mode | rule |
| Findings or hypotheses | 1 |

## Recorded details

### Finding 1: SQL Injection (error-based indicator)

| Field | Value |
|---|---|
| Severity (backend) | high |
| CWE (backend) | CWE-89 |
| Confidence (backend) | 0.8 |

- query.productId: SQL payload [trailing-quote\]: 1'
- response.body: MySQL error [MySQL\]: You have an error in your SQL syntax near productId='1'' (MySQL)

Input containing SQL syntax was followed by a MySQL error in the response, which indicates the value is interpreted inside a SQL statement. Confirm with a boolean or UNION probe before reporting.

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
