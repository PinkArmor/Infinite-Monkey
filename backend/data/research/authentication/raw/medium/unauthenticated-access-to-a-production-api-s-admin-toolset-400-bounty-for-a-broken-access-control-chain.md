---
title: 🔓 Unauthenticated Access to a Production API’s Admin Toolset — $400 Bounty for a Broken Access Control Chain
subtitle: Job schedulers, notification dispatchers, and internal admin tooling, all wide open to the internet 🚨
published: '2026-09-22'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@whitedevil2kghost/unauthenticated-access-to-a-production-apis-admin-toolset-400-bounty-for-a-broken-access-69b12d62de7e
source_url: https://medium.com/@whitedevil2kghost/unauthenticated-access-to-a-production-apis-admin-toolset-400-bounty-for-a-broken-access-69b12d62de7e
---

# 🔓 Unauthenticated Access to a Production API’s Admin Toolset — $400 Bounty for a Broken Access Control Chain

*Job schedulers, notification dispatchers, and internal admin tooling, all wide open to the internet 🚨*

*Published Sep 22, 2026 · Free: Yes*

### 👋 Intro

Every bug hunter has that one finding where the API "looks" secure on the surface — login is gated, payments are gated, user data is gated — and then you poke at the endpoints nobody thinks about, and everything falls apart.

### 🎯 The Target (Redacted)

- **Asset:** `api.[REDACTED].com` — production ASP.NET Core Web API on a cloud PaaS
- **Mirror/staging env:** build-identical staging host (also discovered, separate finding)
- **Impacted controllers:** an internal **Jobs/Tasks** controller, a **Notification** dispatcher, an internal **Support/Admin toolset**, and a pair of **account-validation** endpoints
- **Severity:** 🔴 High (CVSS 3.1 ~8.8), escalating to 🔴🔴 Critical (~9.8) once chained with a weak static secret guarding the admin tooling
- **Bounty:** 💵 **$400** — paid, triaged as valid Broken Access Control

### 🧩 What I Expected

On any same API, endpoints that:

- trigger **internal batch jobs**
- send **push notifications** to real users
- let support staff **void invoices, edit refunds, or modify accounts**

…should be locked down hard. Authenticated, role-checked, ideally not even reachable from the public internet at all.

And sure enough — the customer-facing controllers behaved exactly like that. Hitting user/auth endpoints without a token gave clean, consistent rejections like `"UNAUTHORIZED"` or `"Authorization has been denied for this request."` 👍 Textbook.

### 😬 What I Actually Found

Then I mapped the _rest_ of the API surface — the internal-sounding stuff. And the story changed completely.

#### 1️⃣ The job scheduler was public

Hitting the internal jobs controller **with no credentials at all** returned clean `200` success responses — for jobs that trigger real backend processes like:

- payment/bank reconciliation runs 💰
- subscription downgrade jobs 📉
- promo/referral expiry alert jobs 📣

No token. No API key. No rate limit. Just a bare `GET` request and the job fires (or at minimum, the handler executes and reports success).

#### 2️⃣ The notification dispatcher accepted anonymous submissions

A `POST` to the push-notification "send" endpoint, with a throwaway JSON body, also returned a clean success response. That's the app's own trusted push channel, reachable by literally anyone. 📲⚠️

#### 3️⃣ The support/admin toolset was one weak secret away from full write access

This is the scary one. The internal support toolset — think **void invoice, un-void, edit refund, edit order, clear account suspension, regenerate line items** — was reachable by anonymous requests too.

The tell wasn't a `200`. It was that anonymous requests returned **business-logic errors** (`400`/`500` with real validation messages) instead of an authorization rejection. That's the fingerprint of a request that _sailed past_ the auth layer and landed directly in application code. 🎯

The only thing standing in the way of actually executing these actions was a single **static shared key**, checked manually inside the handler — not a real auth mechanism. No per-user identity, no MFA, no audit trail, and (from testing candidate values) **no rate limiting or lockout** on guesses either.

#### 4️⃣ Bonus: an unauthenticated account-enumeration oracle

Two lightweight "check if this identity is already registered" endpoints (used during signup) were also unauthenticated _and_ unthrottled — meaning anyone could:

- confirm whether a specific email/phone was a registered account 🔍
- enumerate accounts in bulk
- identify likely high-value accounts (admin/support-style addresses tend to follow predictable naming patterns 👀)

### 🔬 Proof, Generalized (No Live Targets, No Real Data)

To keep this writeup safe to publish, here's the _shape_ of what I found rather than working requests against a real host:

bash

```ruby
# Internal job endpoint — no auth required
curl -ks https://[REDACTED]/internal/Jobs/PaymentReconciliation
# → 200 { "is_success": true, ... }
# Notification dispatcher — accepts anonymous POST
curl -ks -X POST -H 'Content-Type: application/json' \
     -d '{"data":{}}' https://[REDACTED]/internal/Notification/Send
# → 200 { "is_success": true, ... }
# Support toolset — reaches business logic, not an auth wall
curl -ks -X POST -H 'Content-Type: application/json' \
     -d '{"account_id":1}' https://[REDACTED]/internal/Support/ClearSuspension
# → 400 { "message": "<business validation error>" }   ⬅️ handler was reached
# Contrast: a properly-protected controller on the SAME api
curl -ks https://[REDACTED]/Users/Auth
# → { "message_code": "UNAUTHORIZED" }   ✅ this is what should happen everywhere
```

The contrast in the last block is the whole finding in one screenshot: **the same API, the same environment, wildly inconsistent policy enforcement.**

### 💥 Why This Matters

**Technical impact:**

- 🎛️ Anonymous control over production background jobs (payment reconciliation, downgrade sweeps, alert runs)
- 📢 A public abuse channel through the app's own push notification system
- 🔑 Admin/support write capability (voids, refunds, account edits) gated by nothing but a guessable static secret
- 🕵️ Full account-enumeration against the live user base

**Business impact:**

- 💸 Financial record tampering risk (fraudulent voids/refunds) if the static key is obtained
- ⚙️ Operational chaos from jobs being triggered out-of-band, desyncing ledgers and notification state
- 🎣 Phishing/impersonation risk via the trusted in-app notification channel
- 📉 Compliance/audit exposure, since payment-adjacent internal surfaces were involved

### 🛠️ The Fix (What I Recommended)

1. **Apply the same authorization policy everywhere.** If `Users`/`Payments`/`Orders` are gated, the job scheduler, notification dispatcher, and support tooling need the _exact same_ gate — no "internal" exceptions.
2. **Kill the static shared secret.** Replace it with real per-operator authentication, role checks, and MFA for anything support/admin-facing.
3. **Network segmentation.** Operational endpoints shouldn't be internet-reachable at all — VPC/allowlist only, regardless of auth.
4. **Audit logging** on every support-tool action — who did what, when.
5. **Rate-limit everything anonymous-adjacent**, including the account-validation/enumeration endpoints.
6. **Trigger jobs via the scheduler, not HTTP.** If a job doesn't need a public trigger, don't give it one.

### 💰 Resolution

Reported through the program's responsible disclosure channel with full reproduction steps, an impact matrix across every affected controller, and a fix checklist. The team triaged it as valid, and it was rewarded at **$400** 🎉. Not a critical-tier payout, but a clean example of how much impact "just try every endpoint with and without a token" can uncover.

### 🧠 Conclusion

This wasn't a clever exploit chain or a novel bug class — it was **inconsistent policy enforcement** across controllers. The team clearly got authorization _right_ on the endpoints they thought of as "the API" (login, payments, orders) and just… never applied the same middleware to the internal-facing stuff.

If you're auditing your own systems, don't just ask _"does auth work?"_ — ask **"does auth work the same way on every single controller, including the ones nobody thinks an attacker will ever look at?"** 🔐

Those are usually exactly the ones they do.