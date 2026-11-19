---
title: 15 Copy-Paste cURL One-Liners to Test an API for IDOR, Auth Bypass and CORS
subtitle: No Burp Suite. No fancy setup. Just your terminal and 15 commands that find the three bugs that pay the most. 🧪
tags:
- Cybersecurity
- Ethical Hacking
- Bug Bounty
- Software Development
- Programming
published: '2026-10-13'
free: false
freedium_url: https://freedium-mirror.cfd/https://medium.com/@bughuntersjournal/15-copy-paste-curl-one-liners-to-test-an-api-for-idor-auth-bypass-and-cors-db436bd7120b
source_url: https://medium.com/@bughuntersjournal/15-copy-paste-curl-one-liners-to-test-an-api-for-idor-auth-bypass-and-cors-db436bd7120b
---

# 15 Copy-Paste cURL One-Liners to Test an API for IDOR, Auth Bypass and CORS

*No Burp Suite. No fancy setup. Just your terminal and 15 commands that find the three bugs that pay the most. 🧪*

*Published Oct 13, 2026 · Free: No*

You don't need a $449 tool. You don't need a lab full of scripts. You need `curl` — the little command-line program that's already sitting on your Mac, Linux box, and even Windows 10/11 today. It sends one web request and shows you the raw answer. That's it. And that raw answer is where the bugs hide.

This article gives you **15 copy-paste one-liners**, split into the three bug types that fill most bug bounty reports:

- 🔢 **IDOR** — can I read _your_ data by using _my_ login?
- 🔑 **Auth Bypass** — does this "locked" door actually check the key?
- 🌍 **CORS** — did they set a browser rule so loosely that any website can read a logged-in user's private data?

I'll explain every single one in plain words, with a clear "✅ this is normal" vs "🚩 this is a bug" so you're never guessing. Beginners will follow it. Pros will keep the list.

> _⚠️ __**The one rule that matters.**__ Only run these against an API __**you own**__, or one that is clearly __**in scope**__ on a bug bounty program you've joined. These are ordinary web requests, but sending them at a stranger's server is not your call to make. Read the scope page first. Every time. This stuff is how you_ earn _trust, not burn it. 🙏_

### First: the 30-second setup that makes all 15 commands clean 🧰

Instead of pasting long ugly URLs fifteen times, we set a few variables once. Open your terminal and run this, filling in your own values:

```bash
export API="https://api.target.com"        # the API you're allowed to test
export TOKEN_A="eyJhbGci...YOUR_TOKEN"      # YOUR login token (account A)
export TOKEN_B="eyJhbGci...SECOND_TOKEN"    # a SECOND account you also control (account B)
export MY_ID="1001"                         # account A's user id
export OTHER_ID="1002"                      # account B's user id
```

Why two accounts? Because that is the secret weapon for IDOR, and I'll show you why in a minute. Making a second free account on the same app is allowed on almost every program, and it turns guessing into _proof_. 🎯

**One more thing — how to actually read a reply.** We'll use two flags a lot:

- `-i` → show me the **response headers + body** (headers are where CORS bugs live).
- `-v` → "verbose," show me **everything** the request and reply sent, line by line.

So the shape of every command is: `curl -i [some headers] "$API/some/path"`. Simple. Now let's hunt. 🏹

### Part 1 — IDOR: "Show me someone else's data" 🔢

**IDOR** means _Insecure Direct Object Reference_. Scary name, baby-simple idea:

> _The app gives each thing an id — user __**1001**__, invoice __**5567**__, order __**88**__. An IDOR is when the app checks that __**you are logged in**__, but forgets to check that the thing __**belongs to you**__. So you log in as yourself… and ask for_ their _id._

Think of a hotel. 🏨 Your key card opens the front door (you're logged in). But if your card _also_ opens every room on the floor, that's IDOR. The door checked that you're a guest. It never checked that it's _your_ room.

#### 1. The classic — ask for another user's object with YOUR token

```bash
curl -i -H "Authorization: Bearer $TOKEN_A" "$API/api/users/$OTHER_ID"
```

You are logged in as account A, but you're asking for account B's profile.

- ✅ **Safe:** `403 Forbidden` or `404 Not Found`. The app said "not yours."
- 🚩 **Bug:** `200 OK` and the body shows **account B's email, name, phone**. You just read a stranger's data with your own key.

#### 2. The id hiding in the query string

Not every id is in the path. Many sit after a ?.

```bash
curl -i -H "Authorization: Bearer $TOKEN_A" "$API/api/invoices?user_id=$OTHER_ID"
```

- ✅ **Safe:** empty list, or only _your_ invoices, or `403`.
- 🚩 **Bug:** you get back invoices that aren't yours. Money data is the kind of IDOR that gets paid fast. 💸

#### 3. The id in the body — reading OR changing someone else

`GET` reads. But `PUT`/`POST` can _change_ things. Point a write at another user's id:

```swift
curl -i -X PUT -H "Authorization: Bearer $TOKEN_A" -H "Content-Type: application/json" -d "{\"name\":\"idor-test\"}" "$API/api/users/$OTHER_ID"
```

- ✅ **Safe:** `403`/`404`. You can't edit what isn't yours.
- 🚩 **Bug:** `200 OK` and account B's name actually changed. That's not "read" IDOR anymore — that's **account takeover territory**. (Tip: set the value to something obvious like `idor-test` so you can undo it and prove it in your report.)

#### 4. Parameter pollution — send BOTH ids and see who wins

Some apps read the first id for the permission check and the _second_ id for the actual data. So hand them both:

```bash
curl -i -H "Authorization: Bearer $TOKEN_A" "$API/api/invoices?user_id=$MY_ID&user_id=$OTHER_ID"
```

- ✅ **Safe:** it uses your id, or rejects the doubled parameter.
- 🚩 **Bug:** the permission layer sees _your_ id and says "ok," but the database layer uses the _last_ id and hands over account B's stuff. This trick is quietly powerful and most people never try it. 🤫

#### 5. Wrap the id to dodge a lazy check

A weak check might compare `id == your_id` and fail the moment the id isn't a plain number. So wrap it in an array, or change the type:

```bash
curl -i -H "Authorization: Bearer $TOKEN_A" -H "Content-Type: application/json" -d "{\"user_id\":[$OTHER_ID]}" "$API/api/orders"
```

- ✅ **Safe:** `400 Bad Request` or a clean rejection.
- 🚩 **Bug:** the check choked on the [ ], skipped the comparison, and the database still understood the number inside. Out comes account B's data.

> 💡 **The IDOR skill nobody teaches: confirm it.** A `200` alone isn't proof — maybe that data is public. So run the same request with **account B's** token (`$TOKEN_B`). If both accounts see the same private record, and account A was never supposed to… now you have a confirmed cross-account read, and a report nobody can argue with. That second-account step is the difference between "I think I found something" and "here is proof." ✅

### Part 2 — Auth Bypass: "Does this lock even work?" 🔑


Here we stop asking _whose_ data it is. We ask something scarier: **does the door check the key at all?**

A huge number of auth bugs are not "I cracked the token." They're "I removed the token and the server gave me the data anyway." 😳

#### 6. Just… delete the key

The simplest test in security. Take a protected request and send it **with no token at all**:

```bash
curl -i "$API/api/users/$MY_ID"
```

- ✅ **Safe:** `401 Unauthorized`. Good — it wants a key.
- 🚩 **Bug:** `200 OK` with real data. The endpoint was _assumed_ to be protected by something earlier in the chain, and it wasn't. This one finding has paid thousands of dollars more times than you'd believe.

#### 7. Send a fake key and see if it's actually checked

A token that _looks_ valid but is garbage. If the server accepts it, the server isn't really verifying anything:

```bash
curl -i -H "Authorization: Bearer not-a-real-token-123" "$API/api/admin/stats"
```

- ✅ **Safe:** `401`/`403`. It checked and said no.
- 🚩 **Bug:** `200 OK`. The server saw _an_ `Authorization` header and just… trusted it. It never checked if the signature was real.

#### 8. The `alg: none` trick — a token with the lock removed

A **JWT** (that long `eyJ...` token) has three parts: a header that says how it's signed, a body with your info, and a signature that proves nobody changed it. The header can say `"alg": "none"` — meaning _"this token has no signature."_ Old or sloppy libraries actually believe it. 😮

Here's a 3-line block that forges one claiming you're an admin — paste it as-is:

```bash
H=$(printf '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '=')
P=$(printf '{"sub":"%s","role":"admin"}' "$MY_ID" | base64 | tr '+/' '-_' | tr -d '=')
curl -i -H "Authorization: Bearer $H.$P." "$API/api/admin/stats"
```

(Notice the token ends with a **dot and nothing after it** — that empty space is where the signature used to be.)

- ✅ **Safe:** `401`/`403`. The server refuses unsigned tokens.
- 🚩 **Bug:** `200 OK` with admin data. The server read your "role": "admin" and never asked for proof. This is one of the most famous JWT flaws for a reason. 🔥 ([PentesterLab has a great deep-dive on JWT attacks.](https://pentesterlab.com/blog/jwt-vulnerabilities-attacks-guide))

#### 9. Pretend you're calling from inside the building

Some admin endpoints are "open" but only to internal/localhost traffic — and they trust headers like `X-Forwarded-For` to decide. So you _tell_ them you're local:

```bash
curl -i -H "X-Forwarded-For: 127.0.0.1" -H "X-Real-IP: 127.0.0.1" "$API/api/admin/stats"
```

- ✅ **Safe:** `403`. It doesn't trust a header you control.
- 🚩 **Bug:** `200 OK`. It believed your "I'm calling from inside the server" claim. You can also try `X-Original-URL` and `X-Rewrite-URL` to point at a blocked path.

#### 10. Walk around the guard with a path trick

The "guard" (a gateway or middleware) often matches the path **exactly** — `/api/admin`. But the app behind it is more forgiving. So you change the path just enough to miss the guard but still hit the app:

```perl
curl -i "$API/api/admin/" ; curl -i "$API/api/Admin" ; curl -i "$API/api/admin%2f"
```

- ✅ **Safe:** all of them `401`/`403`.
- 🚩 **Bug:** one of them returns `200`. A trailing slash, a capital letter, or an encoded / slipped past the rule that was supposed to block `/api/admin`. Same door, different handle. 🚪

### Part 3 — CORS: "Can any website read your private data?" 🌍

This is the most **misunderstood** bug on the list, so read this slowly — because 90% of "CORS reports" are wrong, and knowing the real rule puts you ahead of most hunters.

By default, a browser blocks `evil.com` from reading the response of a request to `bank.com`. That's the **Same-Origin Policy**. **CORS** is how a server says "it's ok, _these_ outside sites are allowed to read me." The bug is when a server says that to **the wrong sites** — including the attacker's.

The server answers with a header: `Access-Control-Allow-Origin` (ACAO). You send an `Origin:` header; you watch what it reflects back.

> _🧠 __**The rule that separates pros from beginners:**__ a reflected origin is only a_ real, juicy bug when `Access-Control-Allow-Credentials: true` is **also** present. That combo means "I'll let the attacker's site read this request **with the victim's cookies attached**" — i.e. steal logged-in data. A plain `Access-Control-Allow-Origin: *` with **no** credentials usually can't touch private data, so browsers won't even allow the dangerous combo. Report the combo, not the star. ⭐❌

#### 11. The reflected-origin test (the one that matters)

```bash
curl -i -H "Origin: https://evil.com" "$API/api/me"
```

Now read the **response headers**:

- ✅ **Safe:** no ACAO header, or ACAO is a fixed trusted domain (not your evil one).
- 🚩 **Bug:** the response headers show **both** `Access-Control-Allow-Origin: https://evil.com` and `Access-Control-Allow-Credentials: true`. It just told the browser "let evil.com read this user's private response." That's the real thing. 🎯

#### 12. The `null` origin — the sneaky trusted word

Developers sometimes whitelist the literal word `null` (it shows up from sandboxed iframes and some apps). An attacker can _make_ a request come from a `null` origin. So test it:

```bash
curl -i -H "Origin: null" "$API/api/me"
```

- 🚩 **Bug:** `Access-Control-Allow-Origin: null` + `Access-Control-Allow-Credentials: true`. "null" is not a safe allow-list entry, and now you can prove why.

#### 13. The substring trap — "contains our name" is not "is our site"

Lazy checks ask "does the origin _contain_ `target.com`?" Two origins pass that bad check but belong to the attacker:

```bash
curl -i -H "Origin: https://target.com.evil.com" "$API/api/me"
curl -i -H "Origin: https://eviltarget.com" "$API/api/me"
```

The first ends in `.evil.com`. The second just glues the name on the front. If either gets reflected with credentials, the server's "check" was really just a text search. 🧵

#### 14. Any-subdomain trust — the quiet doorway

Many apps reflect _any_ `*.target.com`. Sounds fine… until **one** forgotten subdomain has an XSS or is sitting un-claimed (subdomain takeover). Then the attacker controls a "trusted" origin:

```bash
curl -i -H "Origin: https://anything.target.com" "$API/api/me"
```

- 🚩 **Bug (chain):** reflected `https://anything.target.com` + credentials. On its own it's "info." Chained with a weak subdomain, it becomes full private-data theft. The best hunters note this and go look at the subdomains. 🔗

#### 15. The preflight peek — what are they really allowing?

Before a risky request (like `PUT` with a JSON body and cookies), the browser sends a quiet "may I?" request called a **preflight** (`OPTIONS`). The answer tells you how loose the whole policy is:

```bash
curl -i -X OPTIONS -H "Origin: https://evil.com" -H "Access-Control-Request-Method: PUT" -H "Access-Control-Request-Headers: authorization,content-type" "$API/api/me"
```

Read the `Access-Control-Allow-*` headers that come back:

- 🚩 **Watch for:** your evil origin reflected, `Access-Control-Allow-Credentials: true`, `Access-Control-Allow-Methods` including `PUT`/`DELETE`, and `Access-Control-Allow-Headers` echoing `authorization`. That's a server rolling out the red carpet for cross-site, credentialed, _write_ requests. ([PortSwigger's Web Security Academy has the definitive CORS labs](https://portswigger.net/web-security/cors) if you want to practice this safely.)

> ⚡ **Speed tip:** CORS bugs live in headers, so filter for them: `curl -s -i -H "Origin: https://evil.com" "$API/api/me" | grep -i "access-control"` — one clean block of the only lines that matter.

### The one skill that ties all 15 together 🧠

Every command above is five seconds of typing. The actual skill is this:

> **_Stop reading the status code. Start reading the body and the headers._**

Beginners see `200` and move on. The money is in the detail:

- A `200` that returns **someone else's email** → IDOR.
- A `200` **with no token sent** → auth bypass.
- A `200` whose **headers reflect your evil origin with credentials** → CORS.

Same `200`. Three completely different bugs. The command finds the door; _you_ have to look through it. That's why the "✅ safe vs 🚩 bug" lines in this article matter more than the commands themselves. 📖

### The 15-command cheat sheet 📋

Keep this. Paste it in a note. It's your whole first pass on any API:

**IDOR 🔢**

1. Other user's object — `GET /users/$OTHER_ID` with your token
2. Id in the query — `?user_id=$OTHER_ID`
3. Id in a write — `PUT /users/$OTHER_ID`
4. Parameter pollution — send `$MY_ID` **and** `$OTHER_ID`
5. Wrap the id — `{"user_id":[$OTHER_ID]}`, then **confirm with a 2nd account**

**Auth Bypass 🔑**

1. Send **no token** at all
2. Send a **fake** token
3. `alg: none` forged admin token
4. `X-Forwarded-For: 127.0.0.1` (pretend you're internal)
5. Path tricks — trailing slash, caps, `%2f`

**CORS 🌍**

1. Reflected origin + **credentials** (the real bug)
2. `Origin: null`
3. Substring traps — `target.com.evil.com`, `eviltarget.com`
4. Any-subdomain trust (chain with takeover/XSS)
5. The `OPTIONS` preflight peek

### The honest limits (so you look like a pro, not a spammer) 🙏

A premium article tells you where the tool _stops_:

- **A bug for you may be "by design" for them.** Some data _is_ meant to be shared. That's why the second-account confirmation (and reading the docs) matters before you report.
- `curl` doesn't run JavaScript. CORS is a _browser_ rule. `curl` shows you the server is misconfigured; a real exploit needs a browser to actually read the response. Say that honestly in your report — show the headers as proof of misconfiguration.
- **One safe endpoint doesn't mean they're all safe.** Behind one domain there are often many little services, each with its own checks. Test every endpoint on its own.
- **This is the ****_first_**** pass, not the whole job.** These 15 find the easy, high-value stuff fast. When you outgrow them, [Burp Suite](https://portswigger.net/burp) and [OWASP ZAP](https://www.zaproxy.org/) are the next step — but keep this list, because speed wins.

### Your next 15 minutes 👇

1. Pick an API you're **allowed** to test.
2. Run the 30-second setup block (your URL + two tokens).
3. Fire the five IDOR lines. Read the **body**.
4. Fire the five auth lines. Watch for a `200` that should've been a `401`.
5. Fire the five CORS lines. `grep` for `access-control` and look for the credentials combo.
6. Found a 🚩? Confirm it with the second account, screenshot the raw reply, and write it up.

Fifteen commands. Three bug classes. One terminal you already have. The hunters who win aren't the ones with the most expensive tools — they're the ones who **press Enter and actually read the reply.** 🔍

**Hunt hard. Stay in scope. 🐛**

_#BugBounty #APISecurity #IDOR #CyberSecurity #EthicalHacking #InfoSec #CORS #WebSecurity #PenetrationTesting #AppSec #curl #BugBountyTips_