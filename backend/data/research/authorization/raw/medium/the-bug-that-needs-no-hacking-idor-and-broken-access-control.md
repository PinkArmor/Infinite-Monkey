---
title: 'The Bug That Needs No Hacking: IDOR and Broken Access Control'
tags:
- Cybersecurity
- Security
- Web Security
- IDOR
- Broken Access Control
- OWASP
- Pentesting
published: '2026-10-01'
free: true
author: Faizan Baig
freedium_url: https://freedium-mirror.cfd/
---

# The Bug That Needs No Hacking: IDOR and Broken Access Control

*Published Oct 1, 2026 · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up.

One number. Someone else's data.

The first time you find an IDOR, it almost feels like you did something wrong. You're looking at a URL like `https://shop.example.com/invoice?id=1042`, you change `1042` to `1043`, and there it is — someone else's invoice, their name, their address, what they bought. No exploit, no payload, no complicated trick. You just changed a number in the address bar.

That's the whole bug, and it's still one of the vulnerabilities developers and testers most need to take seriously.

The author notes passing the OSCP, which leans heavily on infrastructure and Active Directory rather than web access-control issues — but the habit OSCP drills in applies perfectly here: **enumerate everything, don't ignore the boring stuff.** That mindset is exactly what surfaces bugs like this.

### What IDOR Actually Is

**IDOR = Insecure Direct Object Reference.**

An application uses an identifier supplied by the user to fetch an object, but never checks whether that user is actually authorized to access it.

```text
GET /api/invoices/1042   -> your own invoice
GET /api/invoices/1043   -> if the server returns it too, that's a potential IDOR
```

The app asked "which invoice do you want?" but forgot to ask "are you allowed to see it?"

### IDOR and Broken Access Control

IDOR sits under the broader umbrella of **Broken Access Control** — the rules governing who can access what, what they can change, and what actions they're allowed to perform. When those rules aren't enforced, you get a broken access-control issue. Besides IDOR, that family includes:

- Accessing another user's resources
- Performing admin actions as a normal user
- Modifying data without permission
- Accessing restricted API endpoints
- Bypassing role-based restrictions

### Logged In ≠ Allowed

**Authentication** answers "who are you?" **Authorization** answers "what are you allowed to do?" An app can authenticate a user correctly while completely failing to authorize their actions.

Alice logs in → server confirms "user is authenticated ✓." When Alice requests *another* user's invoice, the server also needs a second check: "is Alice authorized to access this invoice?" Skip that second check, and you have a problem. Being logged in never automatically means being allowed to access everything.

**Vulnerable vs. fixed — the one missing check** (diagram, reconstructed as text):

```text
VULNERABLE
  Request                Session check         Database                Response
  GET /invoice?id=1043 -> logged in? yes  ->  fetch invoice 1043  ->  200 + Bob's invoice

  The app checked WHO you are, never WHAT you may touch.

FIXED
  Request                Session check        Ownership check          Response
  GET /invoice?id=1043 -> logged in? yes  ->  is 1043 yours? NO  ->   404 Not Found

  Authorization is enforced on the server, on every request.
```

### A Simple Example

Three users: Alice (101), Bob (102), Charlie (103).

Alice requests her own profile — `GET /api/users/101` — gets her own data, looks normal. Alice then changes the ID — `GET /api/users/102` — if the server returns **Bob's** private data, authorization has failed. The server shouldn't only ask "does user 102 exist?" — it should ask **"is Alice allowed to access user 102?"** That's the core idea behind IDOR.

### Where to Actually Look for IDOR

IDOR isn't limited to numbers in URLs — anything that looks like an object reference is worth checking.

**API Endpoints** — e.g. `GET /api/orders/5521`. If your account can see order 5521, what happens when you request another test account's order? Modern apps lean heavily on APIs, so this is one of the first places to check.

**Request Bodies** — e.g.:

```json
{
  "user_id": 88,
  "address": "New Address"
}
```

If the server trusts `user_id` without checking authorization, changing it could modify another user's data — more serious than a read, since it's a write.

**Download and Export Features** — paths like `/download/receipt_2291.pdf`, or APIs accepting `file_id`, `document_id`, `invoice_id`. These often expose direct references to files/documents.

**Forgotten Flows** — password reset, email changes, invitations, document sharing, account settings, export functions. Developers may lock down the main app correctly while overlooking an older or less-used endpoint.

**Administrative Functions** — sometimes the issue isn't reading another user's data, it's reaching an admin action as a normal user, e.g. `POST /admin/deleteUser`. If the endpoint relies only on the frontend hiding the button, that's not real security — a user can send the HTTP request directly. **Hiding a button is not access control.**

### The Two-Account Test

No fancy tooling needed — just two accounts you're authorized to control.

**The two-account test** (diagram, reconstructed as text):

```text
1. Make two accounts          2. Use the app as A           3. Swap in B's IDs              4. Read the response
   Account A (attacker)    ->   View, edit, download.   ->   Replace A's object ID    ->   B's data back? Edit worked?
   Account B (victim)           Proxy captures everything.    with one that belongs to B.    That's your finding.

Also try: other HTTP methods (PUT, DELETE), write actions, and IDs inside JSON bodies.

Only test apps you own or have written permission to test.
```

**1. Create two test accounts**

```text
Account A -> Alice
Account B -> Bob
```

Make sure both accounts have their own test data.

**2. Use Account A** — log in as Alice, access one of her own resources (`GET /api/invoices/5001`), capture the request with a proxy such as Burp Suite.

**3. Switch to Account B** — log in as Bob, access one of Bob's own resources first, to establish a baseline for what Bob is normally allowed to see.

**4. Test the object reference** — while authenticated as Bob, request Alice's test object: `GET /api/invoices/5001`.

**5. Compare the response** — if Bob receives Alice's invoice despite having no permission, that's a potential IDOR / broken access control issue. Look at: HTTP status code, response body, returned object, error messages, sensitive info, whether the action actually succeeded. The goal isn't just "can I change an ID" — it's whether the server correctly enforces authorization.

> Only test apps you own, intentionally vulnerable labs, or systems where you have explicit authorization.

### Burp Suite Makes This Easier

```text
Capture request
  v
Identify object reference
  v
Switch to another test account
  v
Replay request
  v
Compare response
```

Example capture:

```http
GET /api/orders/1001 HTTP/1.1
Host: lab.example
Cookie: session=...
```

Then, in an authorized lab, test another object:

```http
GET /api/orders/1002 HTTP/1.1
Host: lab.example
Cookie: session=...
```

Compare:

```text
Expected:    Access denied
Unexpected:  Another user's resource is returned
```

### Don't Test Only GET Requests

A common beginner mistake: only checking whether you can *read* another user's data. IDOR affects write operations too.

| Operation | Example | Potential impact |
|---|---|---|
| Read | `GET /api/profile/102` | Unauthorized information disclosure |
| Update | `PUT /api/profile/102` | Unauthorized modification |
| Delete | `DELETE /api/document/102` | Unauthorized deletion |

When scope allows, check different operations rather than stopping after finding a read-only issue.

### "But My IDs Are Random UUIDs"

Random IDs help, but they're not a substitute for authorization.

Sequential IDs (`1001, 1002, 1003, 1004`) make enumeration easier, but predictability isn't the root cause. Even with a UUID like `550e8400-e29b-41d4-a716-446655440000`, the server still has to check authorization. If that UUID leaks through an email, shared link, log, or another API response, whoever gets it shouldn't automatically gain access.

**Unpredictable IDs are an extra layer. Authorization is the real control.**

### Chaining Can Increase the Impact

An IDOR might look minor at first — say, an endpoint exposing name, email, and user ID. On its own that might seem like limited information disclosure. But vulnerabilities don't live in isolation: if another weak endpoint uses that exposed email in a sensitive workflow, the two issues can be chained into something more serious.

**Lesson:** don't stop at "I can access this" — ask what that access *enables*. In a report, show the actual impact (what an unauthorized user can read/modify/delete), not just "IDOR exists."

### How to Fix IDOR

**1. Check Authorization on the Server**

Don't only check "is the user logged in?" — also check "does this user have permission to access this specific object?"

```python
# Vulnerable
invoice = db.get_invoice(request.args["id"])
return invoice

# Better
invoice = db.get_invoice(
    request.args["id"],
    owner=current_user.id
)
if not invoice:
    return "Not found", 404
return invoice
```

The exact implementation varies by authorization model, but the principle is the same.

**2. Don't Trust Client-Supplied Identity**

Anything the browser sends can be modified — don't blindly trust a body field like:

```json
{ "user_id": 88 }
```

to determine who the current user is. Derive identity from the server-side session or a validated auth token instead.

**3. Deny by Default** — a new endpoint shouldn't automatically grant access to everyone; define who can access it and what they can do.

**4. Centralize Authorization** — if every endpoint reinvents its own permission logic, someone will eventually forget a check. Use shared middleware/policies/authorization functions.

**5. Test Access Control** — automated tests where User A tries to access User B's resource, expecting denial. Catches authorization regressions before production.

### Why This Bug Refuses to Die

Automated scanners struggle here because authorization depends heavily on application context. A scanner can throw odd characters at an input and spot something like SQL injection — but how does it know that `Invoice #1043` belongs to another user? That's a business-logic question. A scanner typically doesn't know who owns the object, which roles should have access, which resources are private, which actions are allowed, or what the app's authorization rules actually are. That's where manual testing and understanding real app behavior matter.

### The Takeaway

If you build applications: a logged-in user is not automatically an authorized user — check authorization on the server, for every protected resource.

If you test applications: get curious about every ID you see. Change it, replay the request, compare the response, try different authorized test accounts. The real question isn't "can I change this ID?" — it's **"what happens when I change it, and does the server correctly enforce authorization?"**

IDOR is a great vulnerability to start with: no exploit toolkit needed, just two test accounts, a proxy, and the habit of asking "wait… what happens if I change this?"
