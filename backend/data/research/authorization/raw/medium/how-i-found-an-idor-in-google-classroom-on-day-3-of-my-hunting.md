---
title: How I found an IDOR in Google Classroom on Day 3 of my Hunting
tags:
- Cybersecurity
- Security
- Bug Bounty
- IDOR
- Google VRP
- Broken Access Control
- Pentesting
published: '2026-07-28'
free: true
author: Marrij Ali Khan
freedium_url: https://freedium-mirror.cfd/
---

# How I found an IDOR in Google Classroom on Day 3 of my Hunting

*Published Jul 28, 2026 · Free: Yes*

> Notes in my own words, following the structure of the original article. Read the source for the author's full write-up. Screenshot content (requests/responses, UI, report status) is converted to text below.

First writeup, and the story of finding an IDOR in Google Classroom on day 3 of hunting there. Google Classroom was the chosen first target simply because it's used daily for university assignments and tasks.

### Mapping the Attack Surface

Testing every feature turned up something in Burp's HTTP history: Google Classroom runs every UI action through a **`batchexecute`** system, identified by an `rpcids` parameter — Google's internal, completely undocumented frontend RPC protocol.

Every UI action triggers a `POST` to the batchexecute endpoint, with `rpcids` telling the server which internal method to call. Posting a comment, for example, looks like:

```http
POST /_/ClassroomUi/data/batchexecute?rpcids=...&sid=...&...
Host: classroom.google.com
```

Mapping different UI actions to their `rpcids` turned up a rough table:

| rpcid | Action |
|---|---|
| `ndas7c` | CREATE announcement |
| `F7asdb` | UPDATE/EDIT announcement |
| `tQbcjc` | READ/FETCH announcement |
| `xxxxxx` | POST private comment on submission thread |

These `rpcids` made it possible to map nearly every UI action on the platform.

After spending a lot of time testing every RPC method, most tests came back clean — Google's auth on the obvious attack surfaces held up, and well-known endpoints had proper authorization checks. Just before moving on to a different target, one last look went to the **private comment** functionality on assignment submissions.

### Why Private Comments Matter

Private comments are a specific Classroom feature for confidential communication between a student and their teacher about a particular submission — the student leaves private notes, the teacher responds, and that thread is explicitly meant to be visible only to the submission owner and the teacher. No other student should be able to see or interact with it.

### Finding the IDOR

Two test accounts were set up — one as attacker, one as victim — both enrolled in the same course with submitted assignments. Intercepting the request fired when posting a private comment on the attacker's own submission revealed the structure: like all batchexecute calls, it carried several ID parameters — course ID, coursework ID, and crucially a **submission ID** identifying whose submission thread the comment targets.

The obvious question: what happens if that submission ID is swapped?

The same request was captured from the second (victim) account, and its submission ID copied. The attacker's own submission ID in the original request was then replaced with the victim's submission ID — keeping the attacker's own session cookies — and the request was sent.

**Server returned `200 OK`.**

Opening the victim's account and checking their private submission thread: the attacker's comment was sitting there, visible to both the victim and their teacher.

Victim's view after the attack (converted from screenshot):

```text
📋 Testing Assignment                                           ⋮
EL OMEGA GAMING · Jun 27
100 points
--------------------------------------------------------------
👥 2 class comments
  Marrij Khan · Jul 8
  ok
  🔵 B Series · Jul 8
  helo
  [Add class comment...]                                   ➤

                                        Your work        Turned in
                                        📄 2.txt
                                        Text
                                        [ Unsubmit ]

                                        👤 2 private comments
                                          Marrij Khan · Jun 27     <- attacker's comment,
                                          att comment                 not supposed to be
                                          🔵 B Series · Jul 8          visible to this student
                                          sasas
                                          [Add private comment...]             ➤
                                        Private comments are only visible to
                                        you and your teachers            ⓘ
```

The authorization check simply wasn't there for this RPC method — the server accepted the request, trusted whatever submission ID was in the payload, and posted the comment without verifying the commenter had any legitimate relationship to that submission at all.

### Getting the Victim's Submission ID Realistically

One remaining question: how would an attacker realistically obtain a victim's submission ID in the wild? Digging through Burp History turned up a response that listed the **submission IDs of every student enrolled in the class**. Confirmed by refreshing the page and re-capturing: a specific endpoint returns every enrolled student's submission ID in its response.

Request/response pair showing the leak (converted from screenshot):

```http
POST /_/ClassroomUi/data/batchexecute?rpcids=...&sid=...&...
Host: classroom.google.com
```

```text
Response (truncated, IDs visible among the payload):
  ...868716613624:co:868711711759\"... null,[\"edu...
  ...,null,2],178254...7825467...
  7296,[\"7082323...],\"c:7...
```

### Verifying From the Teacher's Side

Checked from the teacher's account too — the unauthorized comment showed up there as well.

Teacher's view (converted from screenshot):

```text
B Series                                                No mark
Handed in (See history)

  📄 2.txt
  Text
--------------------------------------------------------------
👤 2 private comments
  Marrij Khan · 27 Jun     <-- Attacker
  att comment
  🔵 B Series · 8 Jul
  sasas
  [Add private comment...]                                  ➤
```

### Reporting

Documented everything and submitted the report to Google's Vulnerability Reward Program. The report came back as a **duplicate**, but confirmation of a legitimate issue was still a win.


### Final Thoughts

Finding a real vulnerability in a Google product while still building skills felt significant, even as a duplicate. The process taught more than expected — not just about bug hunting mechanics, but about how to actually think like a security researcher: map the attack surface systematically, trust nothing on the obvious surface alone, and come back to revisit a feature one more time before moving on.
