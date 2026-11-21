---
title: '$750 Bug Bounty: Bypassing Password Reset Rate Limits via Header Spoofing'
tags:
- Cybersecurity
- Bug Bounty
- Security
- Pentesting
- Hacking
published: '2026-09-12'
free: false
freedium_url: https://freedium-mirror.cfd/https://medium.com/@t4nv1/750-bug-bounty-bypassing-password-reset-rate-limits-via-header-spoofing-cc6a6ffaf724
source_url: https://medium.com/@t4nv1/750-bug-bounty-bypassing-password-reset-rate-limits-via-header-spoofing-cc6a6ffaf724
---

# $750 Bug Bounty: Bypassing Password Reset Rate Limits via Header Spoofing

*Published Sep 12, 2026 · Free: No*

Rate limiting is a fundamental defense mechanism designed to protect sensitive endpoints — such as login forms, password reset requests, and OTP verification paths — from brute-force and credential stuffing attacks. However, when rate-limiting logic relies on unverified HTTP headers to identify client IP addresses, attackers can easily bypass these controls.

During a bug bounty assessment targeting a web application's user authentication subsystem, I identified a rate-limiting bypass on the password reset endpoint that allowed unlimited automated requests, earning a **$750 bounty**.

### Target Mechanism & Initial Testing

The target application allowed users to request a password reset link by submitting their registered email address at `[https://app.target.com/password/reset](https://app.target.com/password/reset)`.

HTTP

```bash
POST /api/v1/auth/reset-password HTTP/1.1
Host: app.target.com
Content-Type: application/json
User-Agent: Mozilla/5.0...
{
  "email": "victim@example.com"
}
```

To prevent abuse and email flooding, the application enforced a rate limit of **5 requests per minute per IP address**.

When making a 6th consecutive request within 60 seconds, the server responded with an HTTP `429 Too Many Requests` status code:

HTTP

```makefile
HTTP/1.1 429 Too Many Requests
Content-Type: application/json
Retry-After: 60
{
  "error": "rate_limit_exceeded",
  "message": "Too many reset attempts. Please try again in 60 seconds."
}
```

### Step 1: Analyzing IP Identification Logic

Backend applications operating behind load balancers, reverse proxies, or Web Application Firewalls (WAFs) often rely on custom request headers to determine the originating client IP address.

Common headers used for IP resolution include:

- `X-Forwarded-For`
- `X-Originating-IP`
- `X-Remote-IP`
- `X-Client-IP`

If the application trusts these headers unconditionally without verifying that they were appended by an internal trusted reverse proxy, a client can manipulate their perceived identity by injecting arbitrary IP values.

### Step 2: Testing Header Injection

To test whether the rate limiter derived client identity from request headers rather than the actual TCP socket connection address, I sent repeated requests while modifying the `X-Forwarded-For` header on each attempt:

HTTP

```bash
POST /api/v1/auth/reset-password HTTP/1.1
Host: app.target.com
Content-Type: application/json
X-Forwarded-For: 1.1.1.1
{
  "email": "victim@example.com"
}
```

After exhausting the 5-request quota for `1.1.1.1`, I updated the header value:

HTTP

```bash
POST /api/v1/auth/reset-password HTTP/1.1
Host: app.target.com
Content-Type: application/json
X-Forwarded-For: 1.1.1.2
{
  "email": "victim@example.com"
}
```

**Result:** The server responded with `200 OK` instead of `429 Too Many Requests`. Incrementing the header value completely reset the counter for the rate-limiting engine.

### Step 3: Impact Analysis

While this bug did not directly leak user data or grant account access on its own, it significantly degraded the security boundary of the authentication system:

- **Email Flooding / Denial of Service:** An attacker could automate thousands of password reset emails to target users, filling their inboxes and causing operational disruption.
- **Token Enumeration Risk:** If password reset tokens possessed insufficient entropy or predictable timestamps, bypassing rate limits enabled brute-force token harvesting.

Because the vulnerability required specific conditions to cause high operational impact, it was classified as a **Medium Severity** issue.

### Summary & Timeline

**AttributeDetailsVulnerability Type**Improper Control of Generation of Code / Rate Limit Bypass**Severity Rating**Medium (CVSS 5.3)**Bounty Awarded**$750**Fix Time**2 Days

- **Day 0:** Vulnerability identified and submitted with reproduction steps.
- **Day 1:** Triaged and confirmed by the security team.
- **Day 2:** Patch deployed to production; bounty awarded.

### Remediation Guidelines

- **Strip or Override Untrusted Headers:** Configure front-end reverse proxies (e.g., NGINX, AWS ALB) to overwrite incoming `X-Forwarded-For` headers from client requests before forwarding traffic to internal application microservices.
- **Use Socket Connection Addresses:** Base client identification strictly on the validated socket connection IP provided by the immediate upstream proxy.
- **Multi-Factor Rate Limiting:** Apply rate limits across multiple dimensions simultaneously (e.g., limit by IP address _and_ by target account identifier/email).