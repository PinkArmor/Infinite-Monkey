# OS Command Injection in storeId (form) on POST /vulnerable/form

Report IM-CMDI-0D2C5F7B · Technical Report · Infinite Monkey

**Severity:** Pending Assessment · **Status:** Confirmed

| Field | Value |
|---|---|
| Severity | Pending Assessment |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-78 (class reference) |
| Status | Confirmed. The active run returned the verdict confirmed_output. |
| Affected asset | http://127.0.0.1:9003 |
| Endpoint | POST /vulnerable/form |
| Vulnerable parameter | storeId (form) |
| Vulnerability class | OS Command Injection |

## Summary

Both benign echo probes returned their random marker, which was absent from the baseline. 2 of 2 output markers observed; 3 of 9 requests used.

## Steps to reproduce

1. Send the baseline request: POST http://127.0.0.1:9003/vulnerable/form with the input set to item42. Response status 200; 6 ms.
2. Send output probe posix_echo_semicolon: POST http://127.0.0.1:9003/vulnerable/form with the input set to item42;echo im_7f3a. Response status 200; marker observed and absent from the baseline; 15 ms.
3. Send output probe posix_echo_pipe: POST http://127.0.0.1:9003/vulnerable/form with the input set to item42|echo im_b21c. Response status 200; marker observed and absent from the baseline; 6 ms.

> These are the requests the backend sent during the recorded run.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
POST /vulnerable/form HTTP/1.1
Host: 127.0.0.1:9003
User-Agent: Mozilla/5.0
Accept: */*

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 8

42 units
```

**Request #1 (baseline)** (recorded by the backend during the test, not a raw capture)

```text
Request: POST http://127.0.0.1:9003/vulnerable/form
Input value: item42
Request body: storeId=item42
Response status: 200
Elapsed: 6 ms
Marker observed: false; new versus baseline: false
Response body excerpt:
42 units
```

**Request #2 (probe)** (recorded by the backend during the test, not a raw capture)

```text
Request: POST http://127.0.0.1:9003/vulnerable/form
Input value: item42;echo im_7f3a
Request body: storeId=item42%3Becho+im_7f3a
Response status: 200
Elapsed: 15 ms
Marker observed: true; new versus baseline: true
Response body excerpt:
42 units
im_7f3a
```

**Request #3 (verification)** (recorded by the backend during the test, not a raw capture)

```text
Request: POST http://127.0.0.1:9003/vulnerable/form
Input value: item42|echo im_b21c
Request body: storeId=item42%7Cecho+im_b21c
Response status: 200
Elapsed: 6 ms
Marker observed: true; new versus baseline: true
Response body excerpt:
im_b21c
```

## Impact

Input that is evaluated by a system shell lets an attacker run commands with the privileges of the application process, which can expose data and the host itself.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Do not pass user input to a shell. Call the program directly with an argument array, validate the value against an allowlist, and run the process with the least privileges it needs.

> General guidance for this vulnerability class.

## Analysis methodology

Bounded active check on one selected input: a fresh baseline and two independent benign output probes; if output does not confirm, up to 3 interleaved timing/control pairs. Requests used: 3 of 9.

## Verification method

An output verdict needs two independent markers that are absent from the baseline. A time-based verdict needs consistent delays across the interleaved pairs.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Assessment confidence | 0.95 (assessment confidence, not exploit probability) |
| Evidence strength | Confirmed by a recorded verification step. |

## AI/RAG contribution

Planner: rule. storeId reaches a stock-check handler; shell-like names rank first.

## Limitations

- loopback lab only

## References

- [CWE-78: Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [OWASP Top 10 A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
