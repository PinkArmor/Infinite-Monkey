---
title: How I Found a Bug That Exposed Hamrobazar Users’ Passwords — and What Happened After I Reported It
subtitle: 'Author: Umesh Giri Platform: Hamrobazar.com'
tags:
- Security
- Information Security
- Responsible Disclosure
published: '2026-08-24'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@umeshgiriplay/how-i-found-a-bug-that-exposed-hamrobazar-users-passwords-and-what-happened-after-i-reported-it-d99bf3a2c704
source_url: https://medium.com/@umeshgiriplay/how-i-found-a-bug-that-exposed-hamrobazar-users-passwords-and-what-happened-after-i-reported-it-d99bf3a2c704
---

# How I Found a Bug That Exposed Hamrobazar Users’ Passwords — and What Happened After I Reported It

*Author: Umesh Giri Platform: Hamrobazar.com*

*Published Aug 24, 2026 · Free: Yes*

### **Author:** Umesh Giri **Platform:** Hamrobazar.com

### Summary

In June 2024, I found a bug on Hamrobazar's website that let a logged-in user accidentally see another user's private account data — including their password hash, phone number, and address — just by trying to change their own email address to one that already belonged to someone else.

I reported it to Hamrobazar right away. They said they'd forwarded it to their tech team. After that, over the next 14 months, I checked in a few times to ask if it had been fixed. I got exactly one reply ("our tech team is working on it"), and then nothing else — no confirmation it was fixed, no further response of any kind, even after I let them know I planned to publish this write-up.

I'm publishing this now because the feature involved no longer seems to work the way it used to, which suggests it's been fixed — though Hamrobazar never actually confirmed that to me.

### How I Found It

I was poking around Hamrobazar's profile settings and noticed that the website's UI didn't even have a field to update your email address — there was simply no option for it on the profile page. That felt odd, so instead of stopping there, I went digging into the API calls the site makes in the background to see how profile updates were actually handled.

That's where I found the `UpdateUserxxxx` API endpoint, and I realized it _did_ accept an email field, even though the UI never exposed a way to submit one. So I tried updating my own account's email to one that I knew was already registered to a different Hamrobazar account — just to see what would happen.

### What the Bug Was

Hamrobazar's website has a page where you update your profile — your name, address, etc. Email wasn't one of the fields exposed on that page in the UI, but the underlying API endpoint behind it still accepted an `email` field. When I submitted that field with an address already registered to a different account, the site would show an error saying "Email is already taken."

The problem was in _how_ it showed that error. Instead of just saying "sorry, that email is taken," the response accidentally included the **entire account record of the other person who owned that email** — things like:

- Their password hash (a scrambled, one-way version of the password — not the plain password itself, but still something an attacker could try to crack offline)
- Their phone number, even if they had it set to hidden
- Their home address details
- Other internal account information that should never be shown to another user

So in effect, if you knew or guessed someone's email address, you could try to "steal" it as your own email and the site would leak that person's private account details back to you as an error message.

### Technical Details

**Endpoint:**

```bash
POST https://api.hamrobazaar.com/xxxxxx/UpdateUserxxxx
```

While logged in as my own account, I sent a request to this endpoint with my normal profile fields, but set the `email` field to an email address I knew belonged to a different, unrelated Hamrobazar account:

```json
{
  "fullName": "Umesh Giri",
  "province": "Bagmati",
  "deviceId": "9e01b1d5-4038-4429-bb43-d2ef7b01ad49",
  "deviceSource": "web",
  "latitude": "0",
  "longitude": "0",
  "email": "<email address belonging to a different account>"
}
```

Instead of a simple "that email is already in use" error, the API responded with the _entire backend record_ of the account that owned that email:

```json
{
    "message": [
        "Email is already taken."
    ],
    "emails_sec": {
        "Id": "CD65EF1B-ADED-4DE8-B4FC-18090607A244",
        "FullName": "xxxxx xxxxx",
        "ApplicationId": "00000000-0000-0000-0000-000000000000",
        "ProfileImgKey": "",
        "CreatedOn": "2015-08-24 00:00:00.0000000",
        "ModifiedOn": "2021-12-30 05:18:44.6366667",
        "ModifiedTimes": 1,
        "Status": 1,
        "Deleted": 0,
        "UserName": "980xxxxxxx",
        "NormalizedUserName": "980xxxxxx",
        "Email": "xxxx@gmail.com",
        "NormalizedEmail": "xxxx@gmail.com",
        "EmailConfirmed": 1,
        "PasswordHash": "AQAAAAEAACcQA[REDACTED]71qDc5Ifw==",
        "SecurityStamp": "5TUVY5V7L7DB3YHFPM5JCD6JP4CUNLVY",
        "ConcurrencyStamp": "0c4b9788-e22d-4f19-a4e5-e0d881bb2ea9",
        "PhoneNumber": "",
        "PhoneNumberConfirmed": 1,
        "TwoFactorEnabled": 0,
        "LockoutEnd": "2022-03-27 12:20:43.4066667 +00:00",
        "LockoutEnabled": 0,
        "AccessFailedCount": 0,
        "ProfileComplete": 0,
        "AverageRate": ".00",
        "HidePhoneNumber": 1,
        "AddressField1": "",
        "AddressField2": "Baneshwor",
        "AddressField3": "Kathmandu",
        "FirebaseToken": null,
        "DeviceSource": null,
        "current_page": 1,
        "CountryCode": 977,
        "PreferredCountryCode": 977,
        "HideEmail": 0
    }
}
```

A few things worth pointing out about this response:

- The `HidePhoneNumber` field is set to `1` for this account, meaning the user had explicitly chosen to hide their phone number — yet the field was still returned in full here. The privacy toggle was cosmetic; the backend never actually enforced it on this endpoint.
- `PasswordHash` is included in full (redacted above only for this write-up). This is a hash, not a reversible ciphertext, but it's still valuable to an attacker for offline cracking attempts, and it should never leave the server under any circumstance.
- The whole exploit required no special tooling — just an authenticated session and a request body with a substituted `email` value. It could be scripted trivially to enumerate many accounts by testing a list of known or guessed email addresses.

### Why This Mattered

- **Password exposure**: Even though it was a hashed password rather than the real one, having it lets an attacker try to crack it offline, without the site noticing or blocking repeated attempts (like it normally would on a login page).
- **Privacy settings were ignored**: Some users had specifically hidden their phone number in their account settings, but this bug leaked it anyway.
- **It could be repeated easily**: Anyone with a Hamrobazar account could try this against other users' email addresses to pull their private info, one account at a time.

### Timeline

- **June 21, 2024** — I reported the bug to Hamrobazar with a clear explanation and example.
- **June 21, 2024** — Hamrobazar replied same day, saying they'd passed it to their tech team.
- **September 1, 2024** — I followed up to ask if it was fixed.
- **September 2, 2024** — Hamrobazar replied: "Our tech team is working on it." That was the last real reply I got.
- **May 3, 2025** — I followed up again. No response.
- **Mid-2025** — I tested it again myself and found the feature no longer works the same way, suggesting it was fixed at some point.
- **Mid-2025** — I let Hamrobazar know I planned to publish this write-up, giving them a chance to respond first. No response.
- **Today** — Still no confirmation, explanation, or acknowledgment from Hamrobazar since that one message in September 2024.

### Hamrobazar's Response, in Short

- They said thank you and passed it along, same day — that part was good.
- After that, in over a year, I got **one** short update and otherwise **silence**, even after multiple direct check-ins and a heads-up that I'd publish this.
- I never received any confirmation that the bug was actually fixed, and never received any acknowledgment for reporting it.

### Why I'm Publishing This Now

Most companies are given something like 90 days to fix a reported security issue before details go public — that's a pretty standard, generous window in the security world. I gave Hamrobazar over a year, plus an extra heads-up before publishing. The endpoint no longer behaves this way when I re-tested it, so I'm including the full technical details here for the record.