---
title: "Auth Bypass: A Story of LinkedIn's Sneaky Session Update Bypass"
tags:
- Cybersecurity
- Security
- Bug Bounty
- Authentication
- Session Management
- HackerOne
- Pentesting
published: '2026-08-19'
free: true
author: Torious
source_url: https://adebayosec.medium.com/auth-bypass-a-story-of-linkedins-sneaky-session-update-bypass-2c9ee712b48c
---

# Auth Bypass: A Story of LinkedIn's Sneaky Session Update Bypass

*Published Aug 19, 2026 · 4 min read · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up. The original request/response screenshots did not load during conversion; the flow below is reconstructed as text from the article's own description of each figure.

Hello friends! Toryy here! An Authentication Bypass discovered on LinkedIn, notable for its unexpected and sneaky nature.

### Overview

Like GitHub, Facebook and other top organizations, LinkedIn has an extra authentication layer on top of the normal "username + password + 2FA" login. This extra layer only surfaces when the user tries to perform a sensitive action. It puts the user into a kind of **"sudo mode"** — elevating their privileges for a limited time, until the action completes, or until the session token expires (logout, token rotation).

LinkedIn (web) challenges the user in two ways, visible in the response of the request fired when trying to access the email settings:

- `challengeType: "Email Pin"`
- `challengeType: "SSP_BLOCKING_CHALLENGE"` (SSP most likely = "Sign-in Security Prompt")

After a lot of fruitless testing on "Email Pin", the author moved to the other one. Many hunters likely miss it simply because they never trigger it: **`SSP_BLOCKING_CHALLENGE`** only shows up when the same account is also signed in on the LinkedIn **mobile app** — the challenge type is set automatically in that case.

### How This Authentication Challenge Works

- It first prompts the user on the **web browser** to check their mobile app and confirm by tapping "Yes" (fig 1.1 — the LinkedIn `SSP_BLOCKING_CHALLENGE` page on web).
- It prompts the user on the **mobile app** to confirm whether they are the one requesting access (fig 1.2 — the `SSP_BLOCKING_CHALLENGE` page on mobile).

```text
Web session (attacker)                Mobile app (victim, signed in)
       |                                      |
       |-- attempt sensitive action --------->|
       |<-- SSP_BLOCKING_CHALLENGE prompt -----|  (fig 1.1, web side)
       |                                       |
       |                           push notification: "Is this you?"
       |                                       |   (fig 1.2, mobile side)
```

### Vulnerability Details

A vulnerability in LinkedIn's **session update mechanism**: it allows an attacker to bypass session revalidation and still perform sensitive account actions — even after the victim explicitly **denies** the request.

**Attack steps:**

1. Attacker attempts to add a phone number / email address on the victim's session → gets challenged as in fig 1.1.
2. Attacker turns on **Request Interception** in their proxy tool (e.g. Burp) to catch the incoming requests.
3. Victim gets the push prompt on their signed-in mobile app (fig 1.2) and, acting rationally, taps **"No, it's not me."**
4. That denial action fires a `POST` request from the mobile side, which the attacker intercepts along with its response (fig 1.3).

   > The response's `Location` header points to an endpoint whose path contains a `paused` directory — indicating the session update failed and is now on hold because of the victim's "No" response.

   Reconstructed from the article's description:

   ```http
   POST /checkpoint/challengesV2/... HTTP/1.1
   Host: www.linkedin.com
   ...

   HTTP/1.1 302 Found
   Location: /checkpoint/challengesV2/inapp/paused/AQEB9gB3z8qezQAAAZWrepDTwxxxxxxxxxxxxxxx?flavour=SETTINGS_CHANGE&challengeId=...
   ```

5. The attacker rewrites the `Location` path in that intercepted response — from the "paused" endpoint to the actual settings-change endpoint for the action they wanted (fig 1.4):

   ```text
   From:
   /checkpoint/challengesV2/inapp/paused/AQEB9gB3z8qezQAAAZWrepDTwxxxxxxxxxxxxxxx
     ?flavour=SETTINGS_CHANGE&challengeId=

   To:
   /psettings/phone/add?challengeId=
   ```

6. Forwarding the modified response, the attacker's privileges are elevated anyway and the browser navigates straight to the phone-number page (fig 1.5) — despite the victim's explicit denial.

```http
HTTP/1.1 302 Found
Location: /psettings/phone/add?challengeId=...
```

From there, the attacker can add arbitrary email addresses or phone numbers to the victim's account — a path to full **account takeover** or other sensitive actions (fig 1.6 — successful arbitrary email address addition).

### Why It Matters

Client-side navigation after a "denied" session-update challenge was still being driven by a value the attacker could rewrite in transit — the "paused" state was enforced only by the path in a redirect response, not re-checked server-side before granting the settings-change page. The lesson: the boundary between two different services/platforms (web and mobile here) deserves extra scrutiny for logic, authentication and authorization checks. Trace every request an action fires, end to end, and verify server-side that a denial actually blocks the sensitive action rather than just redirecting the client to a "paused" page that can be swapped out.
