# ADR 008 — Knowledge notes for SQL and NoSQL injection, and three more probe controls

Date: 2026-12-14. Version remains v0.0. Author: Đặng Đức Tài.

Status: applied on `fix/tai-progress-hardening`. It changes only the five families and the
probe that Đặng Đức Tài owns. Items 1 and 4 of [ADR 002](002-rag-scope-and-next-injection-family.md)
were a group decision, so the group confirms this amendment when the branch is merged.

## Context

Two gaps were measured on 2026-12-14 on the 36 PortSwigger Academy labs of the five families
(`docs/do-luong/2026-12-14-academy/`).

**The knowledge base had no notes for the two injection families.** ADR 002 kept every
injection family on rules and prompts, and the registry refused a retriever to
`sql_injection` and `nosql_injection`. The design chapter of the report describes one
knowledge base for all five families, with SQL and NoSQL notes by technique. The code and
the description disagreed, and the review step of those two families ran without any
reference text.

**The active probe confirmed 6 of 22 injection labs from a clean request.** Before any
change, with default settings:

| What stopped the confirmation | Labs |
|---|---:|
| The TRUE variant was 97.8% similar to the baseline and the threshold was 98%: a navigation link lost its highlight and an HTML-encoded echo (`&apos;`) was not recognised | 5 |
| The injectable input was a cookie or an XML element, which the probe did not select or could not replace; four of these labs also need a control the probe did not have (repeated parity, a repeated small difference, a time delay) | 6 |
| A failed login gives the same page for TRUE and FALSE, and the 500 page names no database | 1 |
| The login is JSON and the flaw is an operator, which the probe never sent | 2 |
| The lab is confirmed only by an out-of-band lookup | 2 (not solved here) |

None of these was a wrong verdict on evidence the probe had. In each case the probe did not
send the one request that would have produced the evidence, or compared two pages with a
threshold that a single changed line could miss.

## Decision

1. **The second knowledge base covers all five families.** `RAG_FAMILIES` gains
   `sql_injection` and `nosql_injection`. The other injection families (XSS, SSTI, OS command
   injection, XXE) are unchanged: they have no family analyzer here and stay on rules and
   prompts, as ADR 002 says.
2. **One note per weakness or variant, three sections.** Every file under
   `backend/app/rag/corpus/<family>/` has `## Mechanism`, `## Trigger conditions` and
   `## Confirmation`, and lists its public sources in the front matter. The three older
   single-file notes are split the same way. Notes are written in the project's own words
   from the listed pages; nothing is copied. A `weaknesses` list in the front matter labels
   which analyzer weaknesses a note explains. Retrieval does not read it.
3. **The query comes from what the transaction shows.** A family analyzer builds its query
   through `rag_query`: the rule findings' weakness names and, for the two injection
   families, the payload kinds and the engine named by the error.
4. **Retrieved notes are returned next to findings, without a model.** The family, sequence
   and probe routes add `knowledge` and `knowledge_retriever` to their responses.
   `POST /api/v1/analyze` and the v0.0 schemas are unchanged. The one-way rule of the review
   step stays: a model may add or re-word, it may not remove a rule finding.
5. **The probe gains three controls and reaches three more input locations.**
   - Quote parity counts without database error text when it holds twice: one and three
     quotes fail with 5xx, two and four do not.
   - A TRUE/FALSE pair whose pages differ only slightly is sent again with other constants,
     and both pages must recur. The clear case needs the TRUE page within 0.95 of the
     baseline and the FALSE page at least 0.08 further away and below 0.90.
   - A time delay is confirmed by three requests: a 3-second sleep that is slow, the same
     payload with a zero delay that is not, and the sleep again. The sleep sits in a subquery
     or a separate statement so it runs once per statement.
   - NoSQL: `$ne` against `$eq` of an unused value, as a JSON object or a bracket parameter.
   - XML leaf values are replaceable. When a filter answers 403 or 406 to a plain payload in
     an XML or JSON body, the value is sent again as character references or `\u` escapes.
   - With no inputs selected, cookies whose names do not look like session material are
     probed after the query and body inputs.
6. **Still not sent:** `UNION`, `OR 1=1`, stacked writes, and anything that reads data.
   `time_based: false` switches the sleep payloads off.
7. **A password change form that names the account** is reported as
   `Password reset trusts client-supplied account identifier` at confidence 0.4. The field is
   also what password managers ask for, so it stays a hypothesis until two responses differ.

## Consequences

- From a clean request with default settings the probe confirms 20 of the 22 injection labs;
  the two out-of-band labs stay unsolved because the backend has no interaction server.
  Rules and sequence analysis report the documented flaw on all 14 authentication and access
  control labs. All 36 labs were used to find and fix these gaps, so these are in-sample
  numbers.
- The sleep payloads for Oracle and Microsoft SQL Server follow the vendors' documented
  syntax but were not run against a live target: the Oracle labs deny `DBMS_PIPE` to the
  application account, and no SQL Server target was available.
- A probe run can now take up to about 25 seconds when it reaches the time-delay phase.
- README, `INFINITE_MONKEY_RULES.md`, `docs/team_handoff.md` and `docs/ai_integration.md`
  still say that no injection family retrieves. They are shared files and are left for the
  group to update when this ADR is accepted.
- The extension lists the returned notes in the Knowledge / RAG tab and in the technical
  report, and its sequence dialog offers every relation the backend implements.
