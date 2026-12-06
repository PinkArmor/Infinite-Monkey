# Potential Administrative function reachable without a privileged session on GET /admin

Report IM-VAC-70480CE2 · Technical Report · Infinite Monkey

**Severity:** High · **Status:** Potential finding

| Field | Value |
|---|---|
| Severity | High |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-285 |
| Status | Potential finding. Indicator from passive analysis of captured traffic. It has not been actively verified. |
| Affected asset | http://127.0.0.1:9000 |
| Endpoint | GET /admin |
| Vulnerability class | Vertical Access Control Weakness |

## Summary

An administrative path answered 200 to a request that carried no privileged session.

## Steps to reproduce

1. Send the captured request: GET http://127.0.0.1:9000/admin
2. Observe at request.url: /admin was requested without a session cookie
3. Observe at response.body: The admin panel markup was returned with status 200.

> These steps restate the captured exchange. Confirm the behaviour before submitting.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /admin HTTP/1.1
Host: 127.0.0.1:9000
User-Agent: Mozilla/5.0
Accept: */*

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8

<h1>Admin panel</h1>
```

## Impact

If a lower-privileged or anonymous caller can reach an administrative function, they can perform actions reserved for a higher role.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Enforce role checks on the server for every administrative route.

## Analysis methodology

Passive analysis of the captured transaction by the Vertical Access Control Weakness analyzer (backend analyzer mode: rule). The tool sent no request to the target for this finding.

## Verification method

None. The finding is an indicator from captured traffic and has not been verified by an active test.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Assessment confidence | 0.70 (assessment confidence, not exploit probability) |
| Evidence strength | Passive indicator only. |

## AI/RAG contribution

None for this result: the backend ran in rule mode.

## References

- [CWE-285: Improper Authorization](https://cwe.mitre.org/data/definitions/285.html)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Top 10 A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
