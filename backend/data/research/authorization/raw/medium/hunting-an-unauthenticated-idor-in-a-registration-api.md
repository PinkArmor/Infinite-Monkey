---
title: Hunting an Unauthenticated IDOR in a Registration API
subtitle: Introduction
tags:
- Bug Bounty Writeup
- Idor
- Owasp Top 10
- Unauthenticated Idor
- Bug Bounty
published: '2026-07-20'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@am8337/hunting-an-unauthenticated-idor-in-a-registration-api-6bb8036162e7
source_url: https://medium.com/@am8337/hunting-an-unauthenticated-idor-in-a-registration-api-6bb8036162e7
---

# Hunting an Unauthenticated IDOR in a Registration API

*Introduction*

*Published Jul 20, 2026 · Free: Yes*

While assessing the registration workflow of a web application during a bug bounty engagement, I came across an interesting API request that caught my attention. Registration endpoints are often overlooked because they are assumed to contain only temporary data, but they can sometimes expose sensitive information if proper access controls are missing.

In this write-up, I'll explain how I identified an **Unauthenticated Insecure Direct Object Reference (IDOR)** that allowed anyone on the Internet to retrieve registration information without logging in.

**> Disclaimer:** Sensitive information has been redacted, and all identifying details have been removed.

#### Target Recon

I started by walking through the user registration process while intercepting requests with Burp Suite.

During the registration flow, one request immediately stood out:

```http
GET /api/SignUp/FindRegisterInfo?IncidentId=<incident_id>
```

The endpoint was hosted on a dedicated account API:

```
[https://account-api.example.com](https://account-api.example.com)
```

The name of the endpoint suggested that it retrieved information related to a registration incident.

At this stage, I had two questions:

**_Does this endpoint require authentication?
Does it validate ownership of the supplied `IncidentId`?_**

#### Initial Testing

The application returned registration details when the request was sent with a valid `IncidentId`.

The next logical step was to determine whether authentication was actually required.

I removed every cookie and authentication header from the request and sent it again.

Surprisingly, the response was exactly the same.

The endpoint continued to return the registration information even though no authenticated session existed.

This indicated that the endpoint was publicly accessible.

#### Verifying the Finding

To ensure the behavior wasn't tied to my session, I performed several additional tests.

First, I repeated the request from a different IP address.

The endpoint continued to return the same data.

Next, I modified the `IncidentId` to another valid identifier.

Again, the API returned registration information belonging to a different registration record.

At this point, it became clear that the endpoint relied entirely on the user-controlled `IncidentId` without enforcing authentication or authorization.

#### Proof of Concept

**Request**

```http
GET /api/SignUp/FindRegisterInfo?IncidentId=<valid_incident_id> HTTP/2
Host: account-api.example.com
```

**Response (Redacted)**

```json
{
 "email": "[victim@example.com](mailto:victim@example.com)",
 "nickname": "victim",
 "incidentId": "…",
 …
}
```

The same response was returned after:

_Removing all cookies.
Removing authorization headers.
Sending the request from another IP address._

#### Root Cause

The endpoint trusted a client-supplied identifier (`IncidentId`) and returned the associated registration information without verifying whether the requester was authorized to access it.

In other words:

_No authentication check.
No ownership validation.
Direct object access based solely on a user-controlled identifier._

_This is a classic example of an __**Unauthenticated IDOR**__._

#### Security Impact

An attacker possessing a valid `IncidentId` could retrieve registration information without logging in.

The exposed information included:

**_Email addresses
User nicknames
Internal registration identifiers_**

Such exposure may enable:

**_User enumeration
Privacy violations
Targeted phishing campaigns
Correlation of internal registration records_**

Because the endpoint was publicly accessible, the attack surface extended beyond authenticated users.

Severity Discussion

Although the vulnerability allowed unauthorized access to sensitive registration data, the program ultimately classified it as **Low Severity**.

The reason was that the `IncidentId` consisted of a **24-character hexadecimal identifier**, providing a sufficiently large search space to make brute-force enumeration impractical.

This highlights an important lesson in bug bounty hunting:

> **A vulnerability's severity depends not only on what is exposed, but also on how realistically it can be exploited.**

Even though random guessing was infeasible, the authorization flaw still existed. If an attacker were to obtain a valid `IncidentId` through logs, browser history, referrer leakage, screenshots, or another vulnerability, they could immediately retrieve another user's registration information.

Remediation

The issue can be addressed by implementing proper object-level authorization:

**Require authentication before accessing the endpoint.
Verify that the authenticated user owns the requested registration record.
Avoid exposing sensitive registration information unnecessarily.
Continue using high-entropy identifiers, but never rely on identifier randomness as the primary security control.
Add monitoring and rate limiting to detect abnormal access patterns.**

Lessons Learned

This finding reinforces an important principle in web security:

**Random identifiers improve security, but they do not replace authorization.**

High-entropy object identifiers reduce the likelihood of successful guessing, yet every request must still be protected by proper authentication and authorization checks. Security should never depend solely on the secrecy or randomness of an identifier.

**References**

**OWASP API Security Top 10 — Broken Object Level Authorization (BOLA)**
**OWASP Insecure Direct Object Reference (IDOR)**
**CWE-639: Authorization Bypass Through User-Controlled Key**