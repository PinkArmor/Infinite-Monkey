# ADR 002 — RAG scope and the next injection family

Date: 2026-10-05. Amended 2026-11-04. Version remains v0.0.

## Amendment 2026-11-18

Authentication Logic and Horizontal IDOR now have implemented corpora, FAISS
indexes, active plans/runs, confirmation replay and reports. They use separate
routes and do not pass through `POST /api/v1/analyze`. All raw, extracted,
research metadata, evaluations and indexes live under `backend/data/`.
Injection families remain rule/prompt based and do not retrieve these corpora.

## Current assignment (2026-11-04)

This amendment supersedes the member names in Decision item 3 and the "next family" wording in item 4. Items 1 and 2 stand: an injection family does not use retrieval.

The method follows the family. Injection uses rules and prompts to steer the LLM. Authentication and Broken Access Control use RAG with the LLM to raise true positive. Names and rows are in `INFINITE_MONKEY_RULES.md`.

Nguyễn Hồng Giáp (B22DCAT103) owns XSS, SSTI, password-based authentication, session authentication, horizontal access control, and IDOR. Đặng Đức Tài (B22DCAT251) owns SQL injection, NoSQL injection, MFA/2FA, account recovery, and vertical access control. Nguyễn Thanh Sơn (B22DCAT247) owns OS command injection, XXE, JWT, OAuth, and context-dependent access control.

Password-based and session retrieval already lives in `backend/app/rag` and `POST /api/v1/authentication/retrieve` plus `POST /api/v1/authentication/analyze`. That pattern is not in published `main` yet. `RAGAnalyzer` stays unused on `POST /api/v1/analyze`. Do not create `infrastructure/vectorstore/` as a second stack.

Published `main` (`9726057`) registers Đặng Đức Tài's five families behind `ANALYZER_MODE=family`. SQL injection and NoSQL injection stay on rules and prompts. Their `rag_topic` strings do not receive a retriever. MFA, password reset, and vertical access control are the families that attach RAG to the existing `FamilyAnalyzer` retriever argument. [ADR 004](004-family-dispatch-and-multi-request-analysis.md) remains a proposal for `?family=` and multi-request analysis.

## Context

Phase 2 of the original plan (`plan/plan1.md`) treated RAG (corpus ingestion, chunking
and vector retrieval over write-ups) as the AI's main knowledge source for every module.
That is no longer the direction the team wants.

The current XSS/injection flow does not retrieve documents. It builds a bounded,
candidate-scoped evidence packet and sends it to the local model with a controlling
prompt and a constrained output schema. RAG is not part of that path.

The people split below replaces the earlier "one person owns a whole pillar" wording.
The recorded scope is the two methods, not a single next injection family for one maintainer.

## Decision

1. **RAG is not part of any injection family.** Injection uses rules and prompts to steer the local LLM. No retrieval, FAISS index, or corpus is added to XSS, SSTI, SQL injection, NoSQL injection, OS command injection, or XXE.
2. **RAG belongs to Authentication and Broken Access Control.** Those families use RAG with the LLM to raise true positive. The running seam is `backend/app/rag` and the authentication retrieve/analyze routes. `RAGAnalyzer` and `infrastructure/vectorstore/` are not the seam.
3. **Ownership follows the assignment table, not one pillar per person.** Superseded names: Member 2 does not own all authorization, and Member 3 does not own all authentication. JWT, MFA, and OAuth are not Nguyễn Hồng Giáp's families. Horizontal access control and IDOR are not Đặng Đức Tài's or Nguyễn Thanh Sơn's families.
4. **SQL injection stays an injection family.** It belongs to Đặng Đức Tài and uses rules and prompts, including the `sql_injection` and `nosql_injection` analyzers on published `main`. A catalog status of `triage_only` or `planned` does not move either family onto RAG. SSTI is already an injection family and belongs to Nguyễn Hồng Giáp.

## Consequences

- `RAGAnalyzer` stays `NotImplementedError` on `POST /api/v1/analyze`. Password-based and session RAG is a separate route and is not a mode of `ANALYZER_MODE`.
- README, `INFINITE_MONKEY_RULES.md`, `docs/team_handoff.md`, `docs/ai_integration.md`
  and `docs/injection_slice.md` keep RAG off every injection family and on Authentication and Broken Access Control.
- The direction for the XSS module is a system prompt plus evaluation. The current
  `OllamaClient` still embeds instructions in the user prompt and does not set Ollama's
  `system` field; enabling a real system prompt is a later implementation step, not a
  change recorded as done here.
- The frozen `/api/v1/analyze` contract, `Analyzer` signature, `LLMClient`/`Retriever`
  ports and the Finding schema are unchanged by this decision.

## Status

Accepted, and amended on 2026-11-04 for the people split. Injection still does not use retrieval. Password-based and session retrieval is implemented for Nguyễn Hồng Giáp. The other authentication and access-control rows are the goal for the person who owns them.
