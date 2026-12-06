# ADR 005 — Behavior-driven workflow: preliminary test, observations, specialised probes

Date: 2026-12-06. Version remains v0.0. Author: Đặng Đức Tài.

## Context

Until now a transaction sent to Infinite Monkey went through passive triage and then to the
analyzer the user picked. Triage and the five families owned by Tài (SQL injection, NoSQL
injection, MFA, password reset, vertical access control) only read the captured exchange.
Measured on 2026-12-05 and 2026-12-06:

- `GET /product?productId=1` analysed for SQL injection gives no finding; the same endpoint
  gives a High finding only after the tester adds the quote by hand.
- A successful UNION exploitation (HTTP 200) gives no finding and no triage suggestion.
- A page that echoes a parameter raw into HTML gets no triage suggestion.

A tester who does not already know where the bug is gets no help deciding what to test, and a
demonstration that starts from a request already carrying the payload shows nothing about
detection.

## Decision

1. Add an active, bounded, user-confirmed **preliminary test** that surveys how the selected
   inputs of one request behave, and derive **observations** from it by rules. An observation
   is behaviour, not a finding.
2. Rank the thirteen supported families from the observations and the existing passive triage
   into five priorities (recommended, low priority, insufficient evidence, context required,
   unsupported). The ranking never locks a test: every family stays selectable.
3. Add **specialised active probes** for SQL injection and NoSQL injection (quote parity and
   true/false condition pairs). The existing passive analyzers still detect payloads and error
   signatures on each probe response; the new layer only generates requests and applies the
   control check.
4. A finding is **Confirmed** only when a control check passes. A probe finding without a
   passing control is reported as "Needs verification".
5. No LLM is used for the preliminary test, the behaviour analysis or the ranking.

The full design, data model and rule tables are in `docs/workflow-redesign.md`.

## API changes

All additive. `POST /api/v1/analyze`, `HttpTransaction`, `Finding` and `Evidence` are unchanged.

| Route | Purpose | Sends requests to the target |
|---|---|---|
| `POST /api/v1/preliminary/inputs` | map the inputs of a request | no |
| `POST /api/v1/preliminary/runs` | start a preliminary test (`user_confirmed` required) | yes, within the budget |
| `GET /api/v1/preliminary/runs/{run_id}` | poll a run | no |
| `POST /api/v1/preliminary/runs/{run_id}/cancel` | stop a run before its next request | no |
| `POST /api/v1/family/{family}/probe` | specialised probes for `sql_injection`, `nosql_injection` | yes, within the budget |

Probe findings reuse `Finding` and mark their evidence through `Evidence.location`:
`probe.request`, `probe.control`, `probe.confirmation`. Clients that do not know these values
still display the findings; they only lose the Confirmed / Needs verification distinction.

Compatibility: a backend without these routes makes the extension show "inputs are not mapped"
on the Preliminary Test tab; every older flow keeps working. An extension without these changes
ignores the routes.

## Consequences

- The tool now sends requests during a step that used to be passive, so two confirmation
  dialogs were added (preliminary test, specialised probes) and both runs have a hard request
  budget, a per-request timeout and no redirect following.
- Requests are sent by the backend with the captured headers and cookies. They do not pass
  through Burp and do not appear in Proxy history; the extension lists every one of them.
- The evaluation numbers of the passive analyzers in chapter 3 are unaffected: the analyzers
  were not changed. The active layer needs its own evaluation on vulnerable/patched lab pairs.
- Authentication and access-control families are not served by character fuzzing. The ranking
  marks them "context required" unless passive triage already points at them.

## Not decided here

- Feeding observations into the RAG queries of the authentication, JWT/OAuth, IDOR and
  context-access services (owned by Giáp and Sơn).
- Using an LLM to explain observations.
- Time-based and UNION-based SQL injection probes.
