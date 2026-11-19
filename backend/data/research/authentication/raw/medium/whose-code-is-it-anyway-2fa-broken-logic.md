---
title: 'Whose Code Is It Anyway: 2FA Broken Logic'
tags:
- Cybersecurity
- Security
- Bug Bounty
- Authentication
- 2FA
- Burp Suite
- Pentesting
published: '2026-10-10'
free: true
author: Kaustubh Asthana
source_url: https://medium.com/@taskhub07/whose-code-is-it-anyway-2fa-broken-logic-7f0bd38437b1
freedium_url: https://freedium-mirror.cfd/https://medium.com/@taskhub07/whose-code-is-it-anyway-2fa-broken-logic-7f0bd38437b1
---

# Whose Code Is It Anyway: 2FA Broken Logic

*Published Oct 10, 2026 · 4 min read · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up.

A lab that breaks two-factor authentication without ever touching a password — not by cracking the code itself, but by exploiting which account the server thinks it's checking the code against.

Two-factor authentication is supposed to be a second, independent check tied specifically to the account that just logged in. This lab breaks that link: the second factor still exists and the code is still genuinely checked, but *which account* that check applies to turns out to be something the application trusts far too easily.

### How the Flow Normally Works

Logging in with a valid username and password doesn't grant access immediately. It redirects to a second page asking for a short numeric code (the second factor), while the server remembers which account that code belongs to using a **cookie**. Submit the right code and the login completes for that account. On the surface, a reasonable design.

### The Logic Flaw

The problem is what the server actually checks at the second step. It isn't re-confirming that the current session genuinely completed the first factor (username + password) as the specific account named in that cookie — it's simply **trusting whatever username the cookie says** and checking the submitted code against *that* account. Nothing ties the cookie's value back to the login that actually just happened.

```text
Expected:  session that passed factor 1 (user A) == account the code is checked against
Actual:    account the code is checked against = whatever username is in the cookie
```

Change the cookie, and the server happily starts verifying a code against a completely different account.

### Confirming the Flaw: Swap the Verify Cookie and Resend

After logging into the tester's own account normally, the request asking for the second-factor page carried a cookie naming the tester's own username as the one pending verification. That request was sent to Burp Repeater, the cookie value swapped to the **target account's** username, and resent — the first real test of the theory.

If the server tied this step to the session that actually logged in, that change should have broken something — an error, a redirect to login, any sign of a mismatch. It didn't: the page loaded exactly as if the target account were the one genuinely waiting on its second factor. That confirmed the core flaw: the server's only source of truth for *whose* code is being checked is a client-supplied value, with nothing underneath actually verifying that claim.

### Why a Placeholder Code Still Had to Be Submitted

Confirming the page loaded was only half the picture — the real code-checking logic lives in a separate request, fired when a code is submitted. To give Burp Intruder a real, correctly structured request to work from, something had to actually be submitted through the form first, even though the digits typed in were certain to be wrong.

That's the whole point of this step: the value itself is disposable and destined to fail. What matters is capturing the exact shape of the real submission request — parameter name, structure, everything Intruder needs as a starting template — rather than hand-building that request from scratch.

### Brute-Forcing the Code with Intruder (Cookie Set to the Target Again)

With a real template captured, the next move is brute force. A four-digit numeric code has exactly **10,000** possible values — small enough to exhaust completely in a reasonable time. Burp Intruder, set to cycle through every value from `0000` to `9999` against the code parameter, can realistically try every single one.

The cookie naming the account under verification had to be set to the target again here too, for the same reason it mattered in the first step: every one of the 10,000 attempts needed to be checked against the target's account specifically, not whatever account the cookie defaulted to. Without resetting it, the whole attack would have spent 10,000 requests brute-forcing the wrong account's code.

```text
Attack setup:
  Cookie: verify_user=<target_username>   (forced, not the attacker's own account)
  Payload position: code parameter
  Payload set: numeric, 0000-9999 (sequential / brute force)
```

### Spotting the Result

Running the full range of possibilities, nearly every response came back identical — failed attempts returning the same ordinary length and status. One request stood apart clearly: a different status code entirely, a redirect rather than a plain response, and a dramatically shorter content length than the rest.

That request's response carried a redirect straight to the target account's page, along with a fresh session cookie. The correct code had been found, and submitting it completed the login as the target — entirely without ever knowing that account's actual password.

### Why This Matters

This lab is a clean example of a control that exists, functions correctly in isolation, and still fails completely because of what it implicitly trusts. The second factor genuinely got checked. The code genuinely had to be correct. The only thing missing was any verification that the account being checked against was actually the one the current session had legitimately authenticated as in the first place. **A second factor that doesn't verify whose account it's protecting isn't really protecting that account at all.**

### Takeaways

- Whenever a multi-step process relies on a client-supplied value to track its own state across steps, that value is a fair target for testing directly — not just the final step's logic.
- A placeholder submission used purely to capture a request's structure doesn't need to succeed, or even make sense. Its only job is giving automation something real to iterate from.
