# ADR 004 — Per-family dispatch and multi-request analysis

Date: 2026-10-18. Amended 2026-11-04. Version remains v0.0. Author: Đặng Đức Tài.

## Amendment 2026-11-18

The Burp dialog now exposes XSS, SSTI, Authentication Logic and Horizontal IDOR
through separate supported actions and routes. The `?family=` query parameter and
multi-request `/api/v1/analyze/sequence` endpoint described below remain proposals;
their absence does not block these four supported flows.

## Ownership (2026-11-04)

The five families in this ADR belong to Đặng Đức Tài (B22DCAT251). SQL injection and NoSQL injection use rules and prompts. They do not take a retriever, even where the class has a `rag_topic` string. MFA, password reset, and vertical access control use RAG with the LLM to raise true positive, on the `FamilyAnalyzer` retriever argument, with their own notes and index. They do not write into `backend/data/knowledge/authentication/`. The people table is in `INFINITE_MONKEY_RULES.md`.

The `?family=` parameter and the sequence endpoint below stay a proposal. This amendment does not implement them. Burp Run Security Test still enables only XSS.

## Context

Branch `jayce-br` adds passive family analyzers behind `ANALYZER_MODE=family`:
`sql_injection`, `nosql_injection`, `mfa`, `password_reset` and
`vertical_access_control`, each with an optional Ollama review step
(`FAMILY_REVIEW=llm`) and labelled cases under `backend/tests/fixtures/cases/`.
Three limits of the current runtime remain:

1. **One analyzer per backend process.** `build_analyzer()` reads `ANALYZER_MODE`
   once. Running `family` replaces the XSS `llm_context` analyzer, and
   `/api/v1/analyze` has no way to say which family the user picked. The Burp
   dialog (`SecurityTestDialog`) only enables XSS, so the new families are only
   reachable through `ANALYZER_MODE=family` and the evaluator.
2. **One transaction per request.** Several checks in the plan need more than
   one request/response pair:
   - vertical access control: the same admin request with a low- and a
     high-privilege session, Referer-based checks, multi-step workflows;
   - MFA: password step followed by a direct request to an account page (2FA
     simple bypass), code reuse, rate limiting;
   - password reset: token reuse/expiry, the e-mailed link after a poisoned
     request.
3. **Timeout.** The Java client waits 10 s by default; a family LLM review can
   take longer on local Qwen. Calls happen only for relevant transactions
   (`is_relevant`), but several families may still call the model in sequence.

## Proposed decision

1. **Optional family selector on `/api/v1/analyze`.** Add a query parameter
   `?family=<registry key>`. Without it the configured analyzer runs exactly as
   today, so the frozen body, response and Java DTOs are unchanged. With it the
   backend runs `RuleAnalyzer` plus that one `FamilyAnalyzer` from the registry,
   whatever `ANALYZER_MODE` says. Unknown keys return 422
   `INVALID_HTTP_TRANSACTION`-style errors with a new code `UNKNOWN_FAMILY`.
2. **Catalog and dialog.** Families implemented in the registry move from
   `planned` to `supported_now` with a new action `run_family_analysis`. The Java
   dialog enables any `supported_now` family and sends `?family=`; XSS keeps its
   own action and active/bypass flow.
3. **Sequence analysis as a separate endpoint.** `POST /api/v1/analyze/sequence`
   takes an ordered list of `HttpTransaction` plus a label per item (`role`:
   `low`/`high`/`anonymous`, or `step`: integer). A new port
   `SequenceAnalyzer.analyze(items) -> list[Finding]` is implemented first for
   vertical access control (compare low vs high responses to the same admin
   request) and MFA (password step + direct account request). In Burp the user
   multi-selects items and tags them in a small dialog; the current
   single-select rule stays for `/analyze`.
4. **Timeout and cost.** Keep the review relevance gate, add
   `FAMILY_MAX_LLM_CALLS` (default 2 per request) and document
   `AI_REQUEST_TIMEOUT_SECONDS=180` for family review, as for `llm_context`.
   Asynchronous jobs are left for a later ADR.

## Consequences

- No change to the `/api/v1/analyze` body, Finding schema or existing Java DTOs;
  the query parameter and the sequence endpoint are additions that need OpenAPI
  snapshot, Java client and test updates in one change.
- XSS behaviour and `ANALYZER_MODE` semantics stay as they are.
- Multi-request findings are reported with the same Finding model; evidence
  locations get an item prefix (`item[1].response.status_code`).

## Status

Proposed — needs team agreement before implementation (changes the API surface
and the Java dialog). Until then the families run through
`ANALYZER_MODE=family` and `python -m app.evaluation`.
