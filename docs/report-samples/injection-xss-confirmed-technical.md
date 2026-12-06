# Cross-Site Scripting (XSS) in q on GET /search

Report IM-XSS-DE995208 · Technical Report · Infinite Monkey

**Severity:** Medium · **Status:** Confirmed

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS 3.1 | Pending Assessment |
| CWE | CWE-79 |
| Status | Confirmed. The browser check returned the verdict confirmed_xss. |
| Affected asset | https://lab.test |
| Endpoint | GET /search?q=seed&page=1 |
| Vulnerable parameter | q |
| Vulnerability class | Cross-Site Scripting (XSS) |

## Summary

Browser verification recorded an execution signal on the attack page and none on the baseline (verdict confirmed_xss). The marker is reflected without encoding in HTML text.

## Steps to reproduce

1. Open the proof-of-concept URL in a browser: https://lab.test/search?q=%3Cimg+src%3Dx+onerror%3Dalert%28%27imxss_7f3a%27%29%3E&page=1
2. Observe the execution signal (dialog_marker) on the attack page; the baseline page does not raise it.

> The URL is built from the payload recorded by the browser verification. Check it in a browser before submitting.

## Request/response evidence

**Captured request** (full capture from Burp)

```text
GET /search?q=seed&page=1 HTTP/1.1
Host: lab.test
User-Agent: Mozilla/5.0
Accept: */*

```

**Captured response** (full capture from Burp)

```text
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8

<p>Results for seed</p>
```

**Active probe observations** (recorded by the backend during the test, not a raw capture)

```text
#1 marker_probe: reflection=observed, transformation=none, structural=risky_context_observed, context=html_text, status=200
<p>Results for imxss_7f3a</p>

```

**Browser verification record** (recorded by the backend during the test, not a raw capture)

```text
State: completed
Mode: headless
Target parameter: q
Verdict: confirmed_xss (confidence 1.0)
Attempt #1 img_onerror_alert: source=lab_sheet, policy=accepted, executed=true
  payload: <img src=x onerror=alert('imxss_7f3a')>
Baseline signal dialog_marker: observed=false
Attack signal dialog_marker: observed=true
```

## Impact

An attacker who gets a victim to load a crafted page can run script in the victim's session on this origin: read page data, act as the user, or capture what the user types.

> General guidance for this vulnerability class, not an assessment of this target. Replace it with the impact you verified.

## Remediation

Encode the value for the HTML text context.

## Analysis methodology

Passive reflection analysis of the captured response, then bounded active probes on one input (requests used: 4 of 5).

## Verification method

Execution is confirmed only when the browser records a dialog, console or window marker on the attack page and not on the baseline page.

## Confidence and evidence strength

| Field | Value |
|---|---|
| Assessment confidence | 1.00 (assessment confidence, not exploit probability) |
| Evidence strength | Confirmed by a recorded verification step. |

## AI/RAG contribution

Model decisions used: 2 of 2.

## References

- [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [OWASP Cross Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
