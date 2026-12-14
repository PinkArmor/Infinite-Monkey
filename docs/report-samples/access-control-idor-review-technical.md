# Potential Horizontal IDOR: sequential_object_reference on GET /api/orders/1002

Report IM-IDOR-D83BA548 · Technical Report · Infinite Monkey

**Severity:** Pending Assessment · **Status:** Needs verification

| Field | Value |
|---|---|
| Severity | Pending Assessment |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-639 (class reference) |
| Status | Needs verification. The result has not been confirmed. Run the verification step before reporting it. |
| Affected asset | http://127.0.0.1:9020 |
| Endpoint | GET /api/orders/1002 |
| Vulnerability class | Horizontal IDOR |

## Summary

The order identifier is numeric and the response owner differs from the session user. GET /api/orders/1002 returned another customer's order to session alice.

## Steps to reproduce

1. Send the captured request: GET http://127.0.0.1:9020/api/orders/1002
2. Recommended check (not performed): Replay with a second account and compare owners.

> No active run has been recorded. The checks listed are suggestions from the review, not results.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /api/orders/1002 HTTP/1.1
Host: 127.0.0.1:9020
User-Agent: Mozilla/5.0
Accept: */*

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 15

{"owner":"bob"}
```

## Impact

A user who changes an object reference can read or act on another user's object. The impact depends on the data and actions behind that endpoint.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Check on the server that the object belongs to the session user on every request, and do not rely on identifiers being hard to guess.

> General guidance for this vulnerability class.

## Analysis methodology

Retrieval-assisted review of the captured transaction.

## Verification method

The result counts as confirmed only after Confirm Execution replays the selected request and the model judges the replayed response.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Evidence strength | Model hypothesis or unconfirmed active result. |

## AI/RAG contribution

The hypothesis was written by the model from the captured transaction and the retrieved notes.

## Knowledge references

- AUTHZ-IDOR-003 (sequential_object_reference), retrieval score 0.87, source: https://portswigger.net/web-security/access-control/idor
- AUTHZ-IDOR-011 (ownership_check_missing), retrieval score 0.74, source: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/

## Limitations

- Missing information: Whether order 1002 is shared with alice.
- An HTTP 200 on a changed reference is not by itself proof of an IDOR.

## References

- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
