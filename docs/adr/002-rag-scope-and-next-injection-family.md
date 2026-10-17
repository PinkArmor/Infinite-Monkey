# ADR 002 — RAG scope and the next injection family

Date: 2026-10-05. Version remains v0.0.

## Context

Phase 2 of the original plan (`plan/plan1.md`) treated RAG (corpus ingestion, chunking
and vector retrieval over write-ups) as the AI's main knowledge source for every module.
That is no longer the direction the team wants.

The current XSS/injection flow does not retrieve documents. It builds a bounded,
candidate-scoped evidence packet and sends it to the local model with a controlling
prompt and a constrained output schema. RAG is not part of that path.

The remaining vulnerability work is owned by the other two team members and needs a
recorded scope for RAG plus an agreed order for the injection families.

## Decision

1. **RAG is not part of the XSS/injection main flow.** The Injection/XSS module
   (maintainer) uses a system-prompt-driven LLM call and its own output evaluation; no
   retrieval, vector store, or corpus is required for XSS.
2. **RAG belongs to the Authentication and Authorization modules.** The two remaining
   members apply RAG inside those modules (corpus, ingestion, chunking, retrieval). The
   existing `Retriever` port, `RAGAnalyzer` skeleton, `infrastructure/vectorstore/` and
   `rag/` remain the technical seams, but they are consumed by Authentication and
   Authorization, not by the injection analyzers.
3. **Bug ownership of the two remaining members.** Authentication and Authorization are
   their bug domains. Following `plan/plan1.md`: Member 2 — Authorization/BFLA
   (method/parameter manipulation, Maker-Checker bypass), Member 3 — Authentication
   (JWT, OTP/MFA, login-step skipping). Both apply RAG inside their module.
4. **Next injection family after XSS is SQLi.** Within the Injection domain, SQLi is the
   next family to implement after the XSS work; the Bug Boundary catalog already lists it
   as `triage_only` and it is not implemented yet.

## Consequences

- `RAGAnalyzer` stays `NotImplementedError`; there is still no runtime RAG mode.
- README, `INFINITE_MONKEY_RULES.md`, `docs/team_handoff.md`, `docs/ai_integration.md`
  and `docs/injection_slice.md` describe RAG as belonging to Authentication/Authorization,
  not as an XSS extension point.
- The direction for the XSS module is a system prompt plus evaluation. The current
  `OllamaClient` still embeds instructions in the user prompt and does not set Ollama's
  `system` field; enabling a real system prompt is a later implementation step, not a
  change recorded as done here.
- The frozen `/api/v1/analyze` contract, `Analyzer` signature, `LLMClient`/`Retriever`
  ports and the Finding schema are unchanged by this decision.

## Status

Accepted. The direction is recorded; the code changes it implies are not implemented yet.
