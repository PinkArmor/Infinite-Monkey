---
title: 'Two Factor Auntication, Multi Factor Auntication, and OTP Bypass: How Attackers Break Two-Factor Authentication'
subtitle: A practical guide to finding flaws in multi-factor authentication flows.
tags:
- Cybersecurity
- Web Security
- Pentesting
- Ethical Hacking
- Bug Bounty
published: '2026-10-04'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@raksharoot/two-factor-auntication-multi-factor-auntication-and-otp-bypass-how-attackers-break-two-factor-a6a5a6800ec8
source_url: https://medium.com/@raksharoot/two-factor-auntication-multi-factor-auntication-and-otp-bypass-how-attackers-break-two-factor-a6a5a6800ec8
---

# Two Factor Auntication, Multi Factor Auntication, and OTP Bypass: How Attackers Break Two-Factor Authentication

*A practical guide to finding flaws in multi-factor authentication flows.*

*Published Oct 04, 2026 · Free: Yes*

#### This is Part 2 of the Web Pentesting series by Raksharoot. Missed the start? Read Part 1 first, then come back here. The full list is here: [Web Pentesting: A Complete Guide](https://medium.com/@raksharoot/web-pentesting-part-1-how-to-pentest-a-web-app-without-missing-the-obvious-e5f98184e9a3?sharedUserId=raksharoot)

> Disclaimer: This article is for educational purposes only. Only test systems you own or have explicit written permission to test. Unauthorized access is illegal. Use legal labs such as OWASP Juice Shop, DVWA, WebGoat, PortSwigger Web Security Academy, TryHackMe, or HackTheBox.

Two-factor authentication is supposed to be the wall that stops account takeover.

You steal a password? You still need the OTP. You phish a login? You still need the token. You find a session bug? MFA should still block you.

But in real bug bounty reports and pentests, MFA is often where things fall apart.

Not because the concept is weak, but because implementations are messy. Developers add MFA as a feature, not as a security boundary. And that's where attackers find gaps.

This article walks through the most common ways Two Factor authentication, Multi Factor Authentication, and OTP mechanisms get bypassed in real web applications.

### 1. Direct Endpoint Access

The MFA page is not the MFA enforcement.

Many applications check MFA only in the UI flow. The backend endpoint that comes after login may not actually require the MFA step to be completed.

**_What to test:_**

- Log in with valid credentials.
- When the MFA prompt appears, try to access the post-login dashboard URL directly.
- if the server returns authenticated content without checking MFA state, you have a bypass.
- Also test the Referer header. Some apps trust it as proof that the user came from the MFA page. That is never safe.

### 2. Token Reuse

A one-time password should be one-time.

**_What to test:_**

- Use a valid OTP.
- Replay the same OTP in a new request.
- If it still works, the token is not being invalidated after use.
- This is common when OTPs are validated but not consumed.

### 3. Unused Tokens and Cross-Account Acceptance

OTPs must be bound to:

- The correct user
- The correct session
- The correct purpose
- The correct transaction

**_What to test:_**

- Generate an OTP for your own test account.
- Try to use it on a second authorized test account.
- If it works, the OTP is not properly bound.

### 4. Token Exposure in Responses

Sometimes the OTP leaks directly.

**_What to test:_**

- Check API responses during MFA flow.
- Look for the OTP in JSON, headers, or hidden fields.
- Check if the OTP appears in logs or debug output.

If the token is in the response, the MFA is effectively useless.

### 5. Verification Link Exploitation

Email verification links are often treated as trusted.

**_What to test:_**

- Register an account.
- Receive the email verification link.
- Check whether using that link grants access to profile or dashboard without MFA.

Some apps treat email verification as a stronger proof of identity than it really is.

### 6. Session Manipulation

MFA should be bound to a specific pre-authentication session.

**_What to test:_**

- Start two sessions for two authorized test accounts.
- Complete MFA in session A.
- Try to transplant that MFA completion state into session B.

If the backend only tracks "MFA done = true" globally, you may bypass it.

### 7. Password Reset Bypass

Password reset flows are a classic weak point.

**_What to test:_**

- Request a password reset.
- Complete the reset.
- Check if the app logs you in automatically after reset.
- See if MFA is required after that login.

In many cases, password reset logs the user in and skips MFA entirely.

Also test whether the same reset link can be reused multiple times.

### 8. OAuth and Federated Login Bypass

Federated login can weaken MFA.

**_What to test:_**

- Log in via OAuth or OIDC.
- Check whether the federated session enforces the same assurance level as password + MFA.
- If the relying party accepts a weaker upstream session, local MFA may be bypassed.

### 9. Brute Force Attacks

OTPs are short. If there is no rate limit, they can be brute-forced.

_No Rate Limit_

- Send repeated OTP attempts.
- Check if the server ever blocks you.
- Even if it returns 401 after 20 tries, test whether a valid OTP still returns 200.

_Slow Brute Force_

- If flow rate limits exist but no global limit, slow brute force is viable.
- Space attempts over time to avoid detection.

_Code Resend Limit Reset_

- Resend the OTP.
- Check if the rate limit counter resets.

_Client-Side Rate Limit Only_

- If throttling is only in JavaScript, replay the request directly.
- The server may not enforce any limit.

_Internal Actions Without Rate Limit_

- Login may be protected.
- Internal account actions may not be.

_Infinite OTP Regeneration_

- If the app regenerates OTPs endlessly with simple codes, brute force becomes easier.

_SMS Resend Costs_

- Not a bypass, but excessive SMS resends can cost the company money.

### 10. Race Condition Exploitation

Single-use tokens can sometimes be used twice if requests are sent concurrently.

**_What to test:_**

- Send the same OTP in multiple parallel requests.
- Check if more than one succeeds.
- If yes, validation and consumption are not atomic.

### 11. CSRF and Clickjacking to Disable MFA

Sometimes the goal is not to bypass MFA, it's to disable it.

**_What to test:_**

- Look for CSRF on the MFA disable endpoint.
- Check for clickjacking on the MFA settings page.
- If an attacker can disable MFA, the account is exposed.

### 12. "Remember Me" Feature Exploits

Remember me cookies are often weak.

**_What to test:_**

- Check if the cookie value is predictable.
- Try guessing or forging it.
- Test if X-Forwarded-For can impersonate the victim's IP.
- Some apps bind remember me to IP, and trust the header.

### 13. Older Versions and Subdomains

Old code often lacks new security controls.

**_What to test:_**

- Check subdomains for older apps.
- Look for /v1/, /v2/ API paths.
- Test whether older endpoints still work without MFA.

### 14. Previous Sessions Not Terminated

When MFA is enabled, old sessions should be killed.

**_What to test:_**

- Log in on one device.
- Enable MFA on another.
- Check if the old session still works.

If yes, a compromised session survives MFA activation.

### 15. Backup Code Flaws

Backup codes are powerful.

**_What to test:_**

- Check if backup codes are generated immediately on MFA activation.
- See if they can be retrieved without re-authentication.
- Test CORS misconfigurations or XSS that could leak them.

### 16. Information Disclosure on MFA Page

Small leaks matter.

**_What to test:_**

- Check if the MFA page reveals phone numbers, email addresses, or user IDs.
- This helps with social engineering and targeted attacks.

### 17. OTP Construction Errors

If the OTP is generated from predictable data, it can be reproduced.

**_What to test:_**

- This helps with social engineering and targeted attacks.
- Check if the OTP is based on time, user ID, or client-supplied values.
- Verify it is generated from a cryptographically secure secret.
- Confirm it is short-lived, single-use, and bound to the correct account and action.

### 18. Decoy Requests

Advanced attackers use decoy requests to:

- Obfuscate brute force attempts
- Mislead rate limiting mechanisms
- Confuse logging and monitoring

This requires a deep understanding of the app's rate limiting behavior.

**_A Simple MFA Testing Checklist_**

- Try direct endpoint access after login.
- Replay used OTPs.
- Test OTPs across accounts.
- Check for token exposure in responses.
- Test email verification links.
- Try session transplantation.
- Test password reset bypass.
- Check OAuth assurance levels.
- Test brute force and rate limits.
- Test race conditions.
- Test CSRF/clickjacking on MFA disable.
- Test remember me cookies.
- Check subdomains and old API versions.
- Check old sessions after MFA activation.
- Test backup codes.
- Check information disclosure.
- Check OTP generation logic.
- Use decoy requests if needed.

### **Final Thoughts**

MFA is not a magic switch. It is a flow, and flows have edges.

The best way to test MFA is to stop thinking of it as a feature and start thinking of it as a state machine. Every transition is a chance for the server to trust the client too much.

**_Test only in legal labs. Report responsibly._** And remember:

> *The goal is not to break in, it's to help developers close the gap before someone else finds it.*

Read the whole series in order: [Web Pentesting: A Complete Guide](https://medium.com/@raksharoot/list/web-pentesting-a-complete-guide-ad31d529002a).