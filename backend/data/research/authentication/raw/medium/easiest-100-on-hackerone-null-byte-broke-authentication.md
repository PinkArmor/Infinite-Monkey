---
title: Easiest $100 on Hackerone | Null Byte Broke Authentication
subtitle: Welcome again!
tags:
- Programming
- Bug Bounty
- Cybersecurity
- Technology
- Tech
published: '2026-04-24'
updated: '2026-04-25'
free: false
freedium_url: https://freedium-mirror.cfd/https://osintteam.blog/easiest-100-on-hackerone-null-byte-broke-authentication-3b63ba2e0a49
source_url: https://osintteam.blog/easiest-100-on-hackerone-null-byte-broke-authentication-3b63ba2e0a49
---

# Easiest $100 on Hackerone | Null Byte Broke Authentication

*Welcome again!*

*Published Apr 24, 2026 · Updated Apr 25, 2026 · Free: No*

So this is the easiest $100 I have ever earned.

Grab your coffee. Let's get into it.

I was testing a web application's account management flow — the kind of functionality most hunters skip over because it feels "too basic." Password changes. Profile updates. Project naming. Boring, right?

Wrong.

I had Burp Suite open, intercepting everything, when I started wondering: _what happens if I sneak in characters that the frontend was never designed to handle?_


I navigated to **Account Settings → Update Password** and crafted a new password containing a Unicode null byte: `\u0000`.

The frontend, being a good citizen, was escaping it to `\\u0000` before sending. So I intercepted the request in Burp and stripped the extra backslash — sending the raw `\u0000` directly to the server.

The server responded with a clean **200 OK**. Password updated successfully.

_Interesting._

Then I tried to log in with that exact password.

**Login failed.**

I went back to Burp, intercepted the login request, removed the extra backslash again — sending the raw null byte — and tried once more.

**Still failed.**

The account was effectively **locked**. Not suspended. Not rate-limited. Just… broken. The password had been stored in one form and was being compared in another.

### What Was Actually Happening

This is a classic **Unicode normalization inconsistency** between two layers of an application:

- **Storage layer**: accepted and stored the password containing `\u0000` as-is
- **Authentication layer**: processed or normalized the same value differently during comparison

The result? The hash stored in the database no longer matched anything a user could realistically type — or even send — at login. The account entered an unrecoverable state without any admin intervention.

The same behaviour surfaced in other input flows too:

- **Profile name fields** — injecting `\u0000` via Burp produced names with embedded null bytes that rendered inconsistently across different parts of the UI
- **Project name fields** — same story, same vector, same root cause

The frontend was doing the right thing by escaping the character. The backend was trusting the raw value on write but not handling it consistently on read.


### Steps to Reproduce

1. Log in and navigate to **Account Settings → Update Password**
2. Set a new password containing `\u0000` (intercept in Burp and remove the frontend-enforced escape)
3. Observe the **200 OK** — the update succeeds
4. Attempt to log in with the new password
5. Login fails — account is now in a locked/unusable state
6. Attempting to send the raw `\u0000` at login also fails — there is no recoverable path for the user

Well I will write more about other bugs once they are fixed. Meanwhile checkout this:

[**List: Fuckin Cool Bugs | Curated by StvRoot | Medium**](https://medium.com/@stvroot/list/stvroots-hacking-list-00b260dd8c3f)
*Fuckin Cool Bugs · 18 stories on Medium*

And lets connect on [Linkedin](https://www.linkedin.com/in/ayush-prajapati-964385254/)