---
title: '12 IDOR Patterns Every Bug Bounty Hunter Should Recognize: Mastering Access Control Flaws'
tags:
- Hacking
- Cybersecurity
- Ethical Hacking
- Bug Bounty
- Cyber
published: '2026-11-09'
free: false
freedium_url: https://freedium-mirror.cfd/https://medium.verylazytech.com/12-idor-patterns-every-bug-bounty-hunter-should-recognize-mastering-access-control-flaws-088921ac5424
source_url: https://medium.verylazytech.com/12-idor-patterns-every-bug-bounty-hunter-should-recognize-mastering-access-control-flaws-088921ac5424
---

# 12 IDOR Patterns Every Bug Bounty Hunter Should Recognize: Mastering Access Control Flaws

*Published Nov 09, 2026 · Free: No*

Ever reported what looked like an obvious IDOR, only to have it marked as "Not a Bug"? You're not alone — broken access control (especially Insecure Direct Object References) is one of the **most** misunderstood and under-tested vulnerabilities in bug bounty programs. Did you know IDORs have topped the OWASP Top 10 year after year? They're quiet, everywhere, and worth a **lot** if you know what you're doing.

Let's break out of the "change-the-ID-and-hope" rut, and get systematic. Here are **12 IDOR patterns** every bug bounty hunter, pentester, or security enthusiast should recognize, with real-world examples and hands-on attack steps.

#### What Is IDOR, Really?

Before we deep-dive, let's clear up a common misconception. You might think IDOR is just about swapping `user_id=1337` for `user_id=2` and hoping for a jackpot. But in real pentests, what really happens is much sneakier — IDs lurk everywhere: URLs, JSON, cookies, even in filenames.

**IDOR (Insecure Direct Object Reference)** is when a web app exposes a reference (like an ID or filename) to an internal object, and fails to check if the current user can actually access it. Classic privilege escalation.

If you're chasing bounties, you **need** to recognize these patterns — because developers keep repeating them.

#### Why IDORs Are Everywhere in Modern Apps

- **APIs are exploding:** REST, GraphQL, mobile backends — all love passing object references.
- **Frontends are decoupled:** React, Angular, or mobile apps just shove IDs back and forth.
- **Developers assume** "security by frontend." **It**'s not working.

If you know where to look, IDORs are like low-hanging fruit. Let's get practical.

#### Numeric Sequential IDs in URLs

This is the bread and butter. If you see something like `/profile/12345` or `/api/orders/54321`, your IDOR alarm should go off.

#### Why It Matters

Many legacy apps — and even newer ones with rushed backends — use simple, incrementing IDs. They're easy to enumerate. If access control's missing, you can pivot into other users' data.

#### How to Exploit

1. **Browse to a resource you own:**

`GET /api/orders/10405`

2. **Swap the ID:**

Try `GET /api/orders/10404`, `10403`, etc.

3. **Check for unauthorized data:**

If you see someone else's order, bingo.

#### Code Example

```vbnet
GET /api/orders/10405 HTTP/1.1
Host: app.target.com
Cookie: session=YOURSESSION

# Change to:
GET /api/orders/10404 HTTP/1.1
```

#### Pro Tip

Sometimes IDs skip numbers (deleted, admin-only, etc). Don't give up if the next number is a 404. Try a range or fuzz with a tool like Burp Intruder.

#### 2. UUID or Hash IDORs

You'd think using UUIDs (`550e8400-e29b-41d4-a716–446655440000`) or MD5/SHA hashes for IDs would stop IDORs. In practice, what really happens is… attackers just copy-paste a valid ID from somewhere else.

#### Why It Matters

Obscurity isn't security. If you can obtain someone else's UUID (from an email link, shared resource, or predictable export), you can access their stuff.

#### Attack Steps

1. **Find a UUID in your own data:**

Example: `/files/550e8400-e29b-41d4-a716-446655440000`

2. **Grab someone else**'s UUID:

— Sometimes listed in JS, emails, or API responses.

Or, brute-force if predictable/short hashes.

3. **Swap and request:**

Replace your ID with the target's.

#### Example

```bash
GET /files/550e8400-e29b-41d4-a716-446655440000

# Swap with another one you find:
GET /files/7e57d004-2b97-0e7a-b45f-5387367791cd
```

#### What to Look For

- UUIDs in URLs, JSON, or query params
- Leaked IDs in public pages, sitemaps, referrals

#### 3. Nested Object References in JSON

APIs love nested objects — that's where IDORs hide in plain sight. Consider this JSON payload:

```json
{
  "user_id": "1578",
  "profile": {
    "bio": "hello world",
    "avatar_id": "789"
  }
}
```

If the backend only validates the top-level `user_id`, but not the nested `avatar_id`, you can mix and match references.

#### Attack Walkthrough

1. **Capture an API request that updates your profile.**
2. Swap the nested `avatar_id` with someone else's.
3. **Send the request and observe. Does your profile now show another user**'s avatar?

#### Why It Gets Missed

Developers often validate permissions at the top level, but skip checks for nested fields.

#### 4. Hidden Form Fields or Parameters

Old-school but still everywhere: you'll find hidden fields in HTML forms, or extra params in API requests.

```lua
<input type="hidden" name="user_id" value="2345">
```

#### How Hackers Abuse It

1. **Edit the hidden field in your browser (or with Burp).**
2. **Submit as another user**'s ID.

Or, in APIs:

```bash
POST /api/v1/ticket/update
{
  "ticket_id": "2009",
  "user_id": "2"
}
```

Change `user_id` to someone else's value. If the backend doesn't re-check, you're in.

#### Why It Works

Frontends often trust that users won't tamper with hidden fields. Guess what? We do.

#### 5. Filename-Based IDORs

File downloads, images, or exports are a goldmine for IDOR. If the filename or path includes a user ID, email, or reference, swap it.

#### Example

```bash
GET /downloads/invoice_10405.pdf

# Try:
GET /downloads/invoice_10404.pdf
```

Or:

```bash
GET /files/user_anna_profile.png
GET /files/user_bob_profile.png
```

This trick works even if the page doesn't link to other users' files — just guess the naming pattern.

#### How to Find Patterns

- Download your own file, look at the filename
- Try nearby numbers or common usernames

#### Pro Tip

Some apps reveal file paths in JS variables or API responses. Check requests and responses carefully.

#### 6. Mass Assignment (Overposting)

Here's where it gets interesting. Suppose you can set fields that aren't shown in the UI — by adding extra keys to your POST or PUT requests.

#### Real-Life Example

```bash
POST /api/v1/account/update
{
  "email": "your@email.com",
  "role": "admin"
}
```

If the backend lets you "overpost" and change fields you shouldn't, you can escalate privileges or switch user identities.

#### Step-by-Step

1. **Send a normal update request via the web app.**
2. Add extra fields (`user_id`, `role`, `isAdmin`) in your request.
3. **See if the backend updates properties you shouldn**'t be able to touch.

#### Why It's IDOR

You're referencing objects (fields, IDs) you shouldn't control. If access control is missing, you get unauthorized access or privilege escalation.

#### 7. Multi-Tenant Data Leakage

Modern SaaS apps often serve multiple customers ("tenants") from the same backend. What's scary? If tenant IDs are exposed, you might jump between organizations.

#### Where to Look

- URLs: `/tenant/1234/dashboard`
- JSON: `{ "tenant_id": "5678", ... }`
- Headers: `X-Tenant-ID: 4321`

#### Exploitation Flow

1. **Find your own tenant ID.**
2. **Swap it for another valid ID.**
3. **Request dashboards, reports, or settings. See if cross-tenant data shows up.**

#### Pro Tip

Test all endpoints, not just the main dashboard. Many "back office" or reporting APIs slip through the cracks.

#### 8. Indirect or Reference Mapping IDs

Sometimes, instead of simple IDs, you'll see reference codes or tokens in requests:

```bash
GET /share/abc123xyz
```

Or as URL shorteners:

```bash
GET /d/5f1e
```

If these codes map to resources but aren't random enough, attackers can enumerate them and access "private" content.

#### Real-World Steps

1. **Shorten or share something with yourself; capture the code.**
2. **Try incrementing, brute-forcing, or guessing other codes.**
3. **Check if you get unauthorized data or resources.**

#### Fuzzing Example

Automate with a simple script:

```bash
for code in $(cat codes.txt); do
  curl "https://target.com/d/$code"
done
```

#### What to Watch For

- Short codes (>8 chars) are easy to brute-force.
- Sometimes, public "share links" don't enforce authentication at all.

#### 9. Action-Based IDORs (Verb Tunneling)

Here's a sneaky one: Sometimes, APIs let you "act on behalf of" other users by specifying their ID in an action.

#### Example

```bash
POST /api/messages/send
{
  "from_user_id": "2",
  "to_user_id": "3",
  "message": "Hello"
}
```

You change `from_user_id` to someone else's ID. If there's no backend check, congrats — you're sending messages as another user.

#### How to Test

1. **Send requests as yourself. Note the parameters.**
2. **Change all user-identifying fields to another user**'s ID.
3. **See what happens** — can you act as another account?

#### Common Scenarios

- Password resets (`user_id` in request)
- Approvals or admin actions
- Comments, posts, or ratings

#### 10. Batch/Bulk Operations

Bulk APIs are **notorious** for missing access checks. Think "delete multiple files" or "update many users" endpoints.

#### Typical Request

```bash
POST /api/v1/files/delete
{
  "file_ids": [123, 124, 125]
}
```

What if you add a file ID you don't own? Or, in a user admin panel:

```bash
POST /api/v1/users/update
{
  "user_ids": [10, 11, 12],
  "role": "editor"
}
```

#### Attack Steps

1. **Collect IDs you**'re authorized for.
2. **Add in IDs that belong to others.**
3. **Send the batch request and monitor the response.**

#### Pro Hunter's Note

In real bug bounties, I've seen this trick work when single-item endpoints have good access control, but batch ones don't. Developers often forget to validate each item in the batch.

#### 11. GraphQL Object References

GraphQL APIs are a new favorite for bug bounty hunters. Why? They're flexible, and sometimes dangerously trusting.

#### Example Query

```javascript
{
  user(id: 10405) {
    name
    email
    role
  }
}
```

If you can change the `id` to enumerate other users, **and** access fields you shouldn't, that's an IDOR — and a juicy one.

#### Exploitation Tips

- Use introspection queries to find all available object IDs.
- Try requesting sensitive fields (`passwordHash`, `isAdmin`, etc).
- See if the API enforces field-level access.

#### Code Example

Try in your favorite GraphQL client:

```css
{
  order(id: 8899) {
    items
    amount
    customer {
      email
    }
  }
}
```

Can you swap `id` for another order?

#### 12. Mobile and Client-Side Only Access Checks

You'd be shocked how many mobile apps **only** check permissions on the client side — not on the backend.

#### How It Happens

- iOS or Android app hides admin features, but API still accepts those requests.
- JS single-page apps don't show "delete" button, but endpoint exists.

#### Attack Story

1. **Intercept app traffic with Burp or a proxy.**
2. **Send API requests for admin or** "hidden" features.
3. **If the backend never checks your role, you**'re in.

#### Real-World Example

Suppose the mobile app only shows order history for your own account. But if you intercept traffic, you see:

```bash
GET /api/orders?user_id=10405
```

Swap `user_id` for someone else's — the backend might happily return their orders. The frontend hides it, but that's not security.

#### How to Systematically Hunt for IDOR: A Practical Checklist

Let's get tactical. When you're testing a target for IDORs, run through this checklist:

- **Map every endpoint** that takes an ID, token, or reference.
- **Test all HTTP verbs.** Don't just stick to GET — try POST, PUT, DELETE, PATCH.
- **Try nested and batch parameters.** Look for arrays, objects, or hidden fields.
- **Test both APIs and web forms. Mobile and desktop clients count too.**
- **Fuzz with IDs you shouldn**'t own:
- Sequential numbers
- UUIDs
- Hashes
- Tenancy IDs
- Shortcodes
- **Check both resources and actions.** It's not just "read" — it's "create", "update", "delete".

And, of course, **always check responses** for clues. Sometimes error messages leak valid IDs, extra data, or hint at missing validation.

#### Tools and Techniques for Finding IDORs

You don't need to be a wizard to find these vulnerabilities — but a few tools make it much easier:

- **Burp Suite or OWASP ZAP:** Intercept, modify, and replay requests.
- **ffuf, wfuzz, or intruder:** Brute-force numeric, hash, or shortcode IDs.
- **Repeater & Sequencer:** For systematically swapping and replaying requests.
- **Custom scripts:** Sometimes, a quick Python or Bash loop is all you need.

For APIs, don't forget tools like **Postman** or **GraphiQL** for GraphQL endpoints.

#### Where Developers Go Wrong

Why do these bugs keep popping up? A few common reasons:

- **Assuming frontend checks are enough**
- **Trusting user-supplied IDs**
- **Forgetting to validate nested or batch objects**
- **Obscuring IDs instead of enforcing access control**
- **Skipping tests for** "internal" or "admin-only" APIs

