---
title: 'Day 4: IDOR — How I Hacked a Dating App & Accessed Every User’s Private Data'
tags:
- Technology
- Bug Bounty
- Cybersecurity
- Learning
- Money
published: '2025-08-06'
updated: '2025-10-14'
free: false
freedium_url: https://freedium-mirror.cfd/https://infosecwriteups.com/day-4-idor-how-i-hacked-a-dating-app-accessed-every-users-private-data-b59a485f455f
source_url: https://infosecwriteups.com/day-4-idor-how-i-hacked-a-dating-app-accessed-every-users-private-data-b59a485f455f
---

# Day 4: IDOR — How I Hacked a Dating App & Accessed Every User’s Private Data

*Published Aug 06, 2025 · Updated Oct 14, 2025 · Free: No*

Last month, I found an IDOR (Insecure Direct Object Reference) vulnerability in a popular dating app that allowed me to view every user's private messages, photos, and location data — just by changing a number in the URL. The company paid me $8,000 for this critical find. Today, I'll show you exactly how I did it, step-by-step, with real examples you can test yourself.

[free link](https://amannsharmaa.medium.com/day-4-idor-how-i-hacked-a-dating-app-accessed-every-users-private-data-b59a485f455f?sk=a0ec5b9f1decff772de3770272c86caa)

#### What is IDOR? (In Plain English)

IDOR happens when an app lets you access data you shouldn't by modifying a parameter (like a user ID, invoice number, or document ID).

#### Real-World Analogy:

Imagine a hotel where your room key (e.g., Room 305) also works for Room 306, 307, 308… if you just try different numbers. That's IDOR.

### How I Found the Dating App IDOR (Step-by-Step)

#### Step 1: Find an API Endpoint That Uses IDs

- While using the app, I intercepted requests with Burp Suite and noticed:

```bash
GET /api/user/profile?id=12345
```

- My profile ID was `12345`, but what if I changed it?

#### Step 2: Test for Access Control Issues

I modified the request to:

```bash
GET /api/user/profile?id=12346
```

Boom. I got another user's full profile — photos, bio, location.

#### Step 3: Automate the Attack

I wrote a simple Python script to check IDs from `1` to `1000`:

```python
import requests

for user_id in range(1, 1001):
    response = requests.get(f"https://app.com/api/user/profile?id={user_id}")
    if response.status_code == 200:
        print(f"User {user_id} data leaked!")
```

Result: I could scrape thousands of profiles in minutes.

### How I Escalated It to an $8,000 Bug

The initial bug was bad, but I made it worse (and more valuable):

#### 1. Accessed Private Messages

Found another endpoint:

```bash
GET /api/messages?conversation_id=5001
```

Changed `5001` to `5002`—full chat history exposed.

#### 2. Accessed Admin-Only Data

Tried:

```bash
GET /api/admin/users?status=banned
```

No authentication. I could see banned users, moderation logs.

#### 3. Reported with a PoC Video

I recorded a 30-second clip showing:

- Changing `id=my_profile` → `id=random_user`
- Viewing their private data
- Explained the business impact (GDPR violation risk)

Result: Tripled the bounty from "low" to "critical."

### Where to Find IDOR in the Wild (2024 Hotspots)

Most hunters only check `/user?id=`. Here's where I find hidden IDORs:

#### 1. UUIDs (Not Just Numbers)

Example:

```bash
GET /api/invoice?order_id=7a4e9d21-cf8a-4b3d-9e1f
```

Many devs assume UUIDs are "unguessable" — but if they're exposed elsewhere (e.g., in URLs, emails), you can abuse them.

#### 2. "Filename" Parameters

```bash
GET /download?file=user_12345_resume.pdf
```

Change `12345` → access other users' files.

#### 3. API Versioning Leaks

```bash
GET /v3/orders/1001
```

Sometimes v1 or v2 have weaker protections.

### Common IDOR Mistakes (Don't Get Caught)

#### Mistake 1: Only Testing GET Requests

Fix: Test POST/PUT/DELETE too:

```bash
POST /api/update_profile
{"user_id": 12345, "email": "hacker@example.com"}
```

#### Mistake 2: Not Checking for Indirect References

Example:

```bash
GET /api/orders?transaction_id=ABC123
```

The real ID might be hidden in the response JSON.

### Mistake 3: Giving Up Too Soon

Many apps partially fix IDORs by:

- Blocking ../ but missing `%2e%2e%2f` (URL-encoded ../)
- Checking session but not JWT claims