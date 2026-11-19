---
title: I Asked How Guests Get Their Identity — and Found a Meeting Logic Flaw
tags:
- Cybersecurity
- Security
- Bug Bounty
- Broken Access Control
- Business Logic
- Pentesting
published: '2026-10-12'
free: true
author: Mohamed Abdelmoatie (3at3ot)
freedium_url: https://freedium-mirror.cfd/
---

# I Asked How Guests Get Their Identity — and Found a Meeting Logic Flaw

*Published Oct 12, 2026 · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up. Screenshot content (requests/responses, UI states) is converted to text below.

### 1. The Initial Clue: Understanding How Guests Are Identified

Business-logic vulnerabilities are interesting precisely because they require more than finding an odd response or injecting a payload into a parameter — they require understanding how an application is structured, how its components depend on each other, and what happens when one component assumes something another component doesn't actually enforce.

This investigation started with a simple observation about a Google-Meet-like online meeting application. The access model was clear: authenticated users could create meetings, while unauthenticated guests could only join existing ones. That raised a question: **how does the application distinguish between guest participants when they have no authenticated account?**

A meeting host needs to know who's waiting to join, who's been admitted, and who's been rejected. Without normal authentication, the app needs some other way to track guest identities.

Comparing cookies between authenticated users and guests turned up something interesting: authenticated users carried a session identifier, while guests carried a separate cookie named `lobbyParticipantId`.

Captured request showing the cookie (converted from screenshot):

```http
POST /api/v1.0/rooms/<room>/request-entry/ HTTP/2
Host: <redacted>
Cookie: sessionid=<redacted>; lobbyParticipantId=1b4e695a-d718-45f1-9173-0d5d0fc19d6d; ...
Content-Length: 22
Sec-Ch-Ua-Platform: "Windows"
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36
```

This suggested a separate mechanism tracks unauthenticated participants. The next question: is that identifier generated and enforced server-side, or can the client influence it?

### 2. Following the Cookie: Who Controls the Participant Identity?

Modifying the `lobbyParticipantId` cookie and watching the server's response: the server **accepted** the modified value and returned it as the participant's ID. First important clue — the supplied value wasn't ignored in favor of an independently server-generated identifier.

A few attack angles (CRLF injection, XSS) were tried first with no luck. Shifting attention from injection to the role this identifier plays in the app's business logic instead: **what happens if an identifier outside the expected format is supplied?**

The app seemed to expect a UUID-like value. Testing with an arbitrary string instead:

```http
Cookie: sessionid=xxxxx; lobbyParticipantId=https://evil.com
```

(The string was just a test value — no actual request to the external domain was needed.)

Server response:

```json
{
  "status": "waiting",
  "username": "medooooo",
  "id": "https://evil.com"
}
```

Turning point: the app accepted a value completely outside its expected identifier format and used it directly as the participant's ID.

Full request/response pair (converted from screenshot):

```http
POST /api/v1.0/rooms/<room>/request-entry/ HTTP/2
Host: <redacted>
Cookie: sessionid=<redacted>; lobbyParticipantId=https://evil.com; ...
Content-Length: 22
```

```http
HTTP/2 200 OK
Date: Mon, 25 May 2026 15:29:21 GMT
Content-Type: application/json
Vary: Accept-Encoding
Vary: origin, Accept-Language, Cookie
X-Frame-Options: DENY
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: same-origin
Cross-Origin-Opener-Policy: same-origin
Set-Cookie: lobbyParticipantId="https://evil.com"; HttpOnly; Path=/; SameSite=Lax; Secure

{
  "status":"waiting",
  "username":"medooooo",
  "id":"https://evil.com",
  "color":"hsl(224, 50%, 45%)",
  "liveKit":null
}
```

Full impact wasn't established yet — the next step was figuring out how other parts of the app rely on this identifier.

### 3. The First Impact: A Participant the Host Couldn't Remove

Following the identifier into the meeting's moderation workflow: a host can normally remove or reject guests waiting in the lobby. Using a separate browser as the host, an attempt was made to remove the guest whose `lobbyParticipantId` held the arbitrary string.

The removal didn't work. The participant couldn't be properly removed through the host's normal moderation controls, because the identifier didn't match the format that functionality expected.

Request/response showing the rejected removal attempt (converted from screenshot):

```http
POST /api/v1.0/rooms/<room>/.../enter/ HTTP/2
Host: <redacted>
Cookie: csrftoken=<redacted>; ... visid_incap_3272860=...; incap_ses_1572_3272860=...
Content-Length: 56
```

```http
HTTP/2 400 Bad Request
Content-Type: application/json
Content-Length: 44
Vary: origin, Accept-Language, Cookie
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: same-origin
Cross-Origin-Opener-Policy: same-origin

{
  "participant_id":[
    "Must be a valid UUID."
  ]
}
```

The joining workflow accepted a value the moderation workflow couldn't correctly handle.

**Steps to reproduce: malformed participant identity**

1. Open a meeting as a guest user.
2. Intercept the request sent when requesting entry to the meeting.
3. Modify the cookie named `lobbyParticipantId` — e.g. `lobbyParticipantId=https://evil.com`.
4. Send the request. Example:
   ```http
   Cookie: sessionid=xxxxx; lobbyParticipantId=https://evil.com
   ```
5. Observe that the server accepts the attacker-controlled value and uses it as the participant identifier. Server response:
   ```json
   { "status":"waiting", "username":"medo2", "id":"https://evil.com" }
   ```
6. The meeting host/admin can no longer properly remove the malicious participant from the lobby.
7. Repeat with different arbitrary values to confirm the behavior reproduces.

The host's participant panel (converted from screenshot) showed the result: multiple duplicate lobby entries, all named the same guest username, each with an "Accept"/"✕" control that couldn't actually clear them:

```text
Participants
  IN ROOM

  Lobby                                    4  ⌄
    🟣 medooooo          [Accept] [✕]
    🔵 medooooo          [Accept] [✕]
    🟢 medooooo          [Accept] [✕]
    🟢 medooooo          [Accept] [✕]

  Contributors                              1  ⌄
    🟣 mo onee (You)         Host        🔇  ⋮
```

### 4. Going Deeper: What If the Identifier Belongs to Someone Else?

After confirming the moderation bypass, the next question: is the problem limited to malformed values, or does it go further? The server accepted an identifier from a client-controlled cookie — so **what happens if a valid identifier belonging to an existing participant is supplied instead of an arbitrary string?**

Using two guest sessions in one meeting: the `lobbyParticipantId` tied to one participant was identified, then the *other* session's cookie value was swapped for that same identifier, and the join request was resubmitted with the modified cookie.

The result was more serious: the original participant was removed/replaced, and the second guest joined **using the original participant's identity reference.** The app didn't adequately protect the relationship between a participant identifier and the session it actually belonged to.

**Steps to reproduce: reusing another participant's identifier**

1. Join a meeting as a guest user.
2. Obtain a valid `lobbyParticipantId` belonging to another participant.
3. Intercept the request sent while requesting entry to the meeting.
4. Replace your own `lobbyParticipantId` cookie value with the victim's identifier.
5. Send the modified request.
6. Observe: the victim participant gets removed/disconnected.
7. The attacker joins instead, using the victim's identifier.

The victim's browser (converted from screenshot) showed the disconnection directly:

```text
You have joined the meeting
from another device

   [Rejoin the meeting]   [Return to home]

 What do you think about the quality of your call?
   1    2    3    4    5
 very poor            excellent
          [ Submit ]
```

Meanwhile, the attacker's session (converted from screenshot) showed them now occupying the meeting under the victim's own username (muted mic icon, username `medoooo` visible in the call UI) — the attacker had effectively taken over the victim's participant slot.

### 5. Understanding the Full Security Impact

The two tests exposed different consequences of the same underlying weakness.

**A. Lobby moderation bypass** — supplying an identifier outside the expected format lets a guest create a lobby entry the host can't properly remove through normal moderation controls, undermining the host's ability to control who's waiting to join.

**B. Repeated lobby disruption** — the guest can repeat the process with different arbitrary identifiers to create multiple distinct lobby entries from the same session, forcing the host to deal with repeated entries and disrupting the admission process. The demonstrated impact is repeated lobby disruption specifically; a broader denial-of-service claim would need evidence of a larger availability impact.

**C. Participant replacement** — reusing a valid participant identifier lets a guest cause the original participant to be removed or replaced and take their place in the participant state, affecting the victim's availability and the integrity of the meeting's participant list.

### 6. Evaluation

**First report:** *"Improper Access Control on `<endpoint>` via Cookie `lobbyParticipantId` leads to Privilege Escalation."* Submitted May 25, 2026. Triage status: Assessed, severity **7.5 (High)**, CWE-284 (Improper Access Control — Generic).

**Second report:** closed as a duplicate of the first (converted from screenshot):

> "Hi 3at3ot1, Thanks for your report and for participating in our program. Unfortunately, based on what we have observed internally, this report is a duplicate of your own previous report. Indeed, while these two reports may be different in their post-exploitation, they rely on the same base exploitation. As such, the same fix deployed for your previous report will also remediate the current report. Your report is closed with status **Informative**, so that you don't lose ranking points. We hope that you will continue participating in our program and we wish you better luck with your next findings. Regards."

### 7. Final Takeaway

The finding started with a simple question: how does the application identify guests who don't have accounts? Comparing cookies between authenticated users and guests turned up `lobbyParticipantId`, and testing whether it could be controlled led straight to it. Once the server was shown to accept arbitrary values, following that identifier through the app revealed it could break lobby moderation and let one participant replace another entirely.

The main lesson: don't stop the moment you find something you can manipulate. Understand how the application actually *uses* that value, and what happens when other features depend on it. A cookie can look like an ordinary piece of data — but if the app trusts it to decide who someone *is*, changing it can have consequences far beyond that single value. Instead of asking only "can I modify this value?", ask: **"what can I do if the application trusts a value it shouldn't?"**
