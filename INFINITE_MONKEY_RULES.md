# Infinite Monkey — Team Rules and Architecture

Version: **v0.0**. This is the current implementation guide. The local `plan/`
directory contains working notes and is intentionally excluded from GitHub.

Current runtime addendum: Burp supports XSS, output-based Command Injection,
loopback XXE, SSTI, Authentication Logic, JWT & OAuth, Horizontal IDOR,
Context-Dependent Access Control and the five passive families (SQL injection,
NoSQL injection, MFA, password reset, vertical access control). Command Injection
and XXE use separate bounded active routes. Authentication Logic, JWT & OAuth,
Horizontal IDOR and Context-Dependent Access Control use separate RAG/active
routes and their own FAISS corpora; each passive family runs on
`POST /api/v1/family/{family}/analyze`, and MFA plus vertical access control also
accept a labelled 2-10 capture sequence on `POST /api/v1/sequence/analyze`.
`POST /api/v1/analyze` remains the injection/passive route and may include
optional `analysis_scope` and `technologies`.

Documentation convention: `docs/` contains shared architecture/contracts, operational
instructions and the consolidated current state for teammates and their AI agents.
Put per-step plans, completion reports, test-run logs and review notes in `plan/`.
Do not create a new numbered AI-step report in `docs/`. Update the shared guide when
the current implementation changes; published instructions must work without plan/.
See [AI integration](docs/ai_integration.md) for the current AI boundary.

## Product boundary

Infinite Monkey is a user-driven Burp extension. A user selects one entry
in HTTP History, right-clicks **Send to Infinite Monkey**, and explicitly submits the
selected request/response to the local backend. The extension does not analyze every
history entry automatically. After triage and explicit user selection it can send
bounded XSS/SSTI probes or bounded Authentication/Authorization mutations.

```text
HTTP History → context menu → AnalysisJob (Java)
→ worker → HttpTransactionExtractor → POST /api/v1/analyze
→ AnalysisService → Analyzer → Finding[] → Infinite Monkey tab
```

The backend currently uses a deterministic passive `RuleAnalyzer`; `MockAnalyzer` is
retained for transport tests. The Ollama adapter, AI input/output models, XSS prompt
builder, strict source-grounded parser, and Finding mapper exist, but no LLM analysis is
enabled by default. `LLMAnalyzer` is the earlier `llm` baseline; the newer candidate-scoped
XSS pipeline is selected with `ANALYZER_MODE=llm_context`. One live Burp/Qwen Academy
transaction and the Ollama-off error path have passed technical acceptance. This does
not establish XSS detection accuracy. Markdown/PDF report export is implemented;
automatic unrestricted exploit generation is not. Who owns each family, and which of the two methods that
family uses, is in Assignment below.

The injection slice adds `HttpNormalizer`, `InjectionFeatureExtractor`, and
`ReflectionContextClassifier` behind RuleAnalyzer. Reuse these pure components for
future analyzers. [Injection guide](docs/injection_slice.md) documents their limits;
[ADR 001](docs/adr/001-injection-normalization.md) records the compatible optional
`header_entries` wire addition. Reflection findings remain unverified observations.

## Repository layout

```text
backend/app/
  main.py                         # composition root and error mapping
  api/analyze.py                  # HTTP boundary only
  domain/models/                  # HttpTransaction and Finding wire models
  domain/interfaces/              # Analyzer, LLMClient, Retriever ports
  services/analysis_service.py    # analyzer orchestration
  services/http_normalizer.py     # ordered inputs with location/occurrence
  features/                      # injection reflection and lexical context
  infrastructure/analyzers/       # mock, rule, implemented LLM, RAG placeholder
  infrastructure/llm/             # Ollama transport and configuration
  prompts/                        # reflected-XSS prompt construction
  parsers/                        # JSON/schema/source-grounding boundary
backend/tests/
burp-extension/src/main/java/
  extension/                       # Montoya bootstrap and lifecycle
  contextmenu/                     # explicit user trigger
  service/                         # queue and backend submission
  http/                            # extraction and HTTP client
  model/                           # Java DTOs and AnalysisJob
  ui/                              # job table, finding list, detail panel
burp-extension/src/test/java/
docs/                              # handoff and frozen contract
```

`plan/` is local-only and ignored. Build output, virtual environments, Maven caches,
IDE files, logs, `.env`, and Python caches are also ignored.

## Dependency direction and patterns

Use Ports and Adapters with Strategy and constructor dependency injection:

```text
API/router → AnalysisService → domain ports
                              ↑
              infrastructure implementations
```

- Domain models and interfaces must not import FastAPI, Montoya, Swing, an LLM SDK, or a vector-store SDK.
- Routers validate input, obtain the service, return a response, and map known errors. They contain no analysis logic.
- `AnalysisService` calls the injected `Analyzer`; it must not branch on `rule`, `llm`, or `rag` throughout the codebase.
- Concrete adapters are created at the composition root (`create_app` for Python, `BurpExtension` for Java).
- Java extraction only maps Burp objects to DTOs. Context-menu actions call `AnalysisSubmissionService`.
- All extraction/network work runs on a bounded worker, never Swing EDT or a Burp traffic callback. UI mutation runs on EDT.
- Do not add a pattern, singleton, event bus, or framework without a concrete problem and a reviewed decision.

## Frozen v0.0 contract

`POST /api/v1/analyze` remains the frozen injection/passive analysis endpoint. Other
families use dedicated routers for retrieve/analyze/active execution. The request is one
`HttpTransaction` with `request` and `response`; headers and parameters are
`dict[str, str]`, body is `string | null`, and response status is 100–599.

Success:

```json
{"status":"success","findings":[],"analysis_scope":null,"technologies":[]}
```

`analysis_scope` and `technologies` are optional and omitted when empty.

Errors use:

```json
{"status":"error","error":{"code":"...","message":"..."}}
```

`Finding` must keep exactly these public fields: `weakness`, `cwe`, `severity`,
`confidence`, `evidence`, `explanation`, and `recommendation`. Severity values are
`info`, `low`, `medium`, `high`, and `critical`. Evidence contains `location` and
`description`. An empty finding list is valid. Reflected input is an observation,
not confirmed XSS.

The complete contract is [docs/api_contract_v0.0.md](docs/api_contract_v0.0.md), with
an OpenAPI snapshot at [docs/contracts/analyze-v0.0.openapi.json](docs/contracts/analyze-v0.0.openapi.json).
The frozen-contract test must pass. Do not change a DTO, endpoint, enum, error code,
or field name in one branch only.

## Assignment

The method follows the vulnerability family. Dates in the local thesis plan are approximate. An agent reads its person's row and uses only that method for that family.

| Person | Injection: rules and prompts | Authentication: RAG and LLM, raise true positive | Broken Access Control: RAG and LLM, raise true positive |
|---|---|---|---|
| Nguyễn Hồng Giáp (B22DCAT103) | XSS, SSTI | Password-based, session and persistent session | Horizontal, IDOR |
| Đặng Đức Tài (B22DCAT251) | SQL injection, NoSQL injection | MFA/2FA, account recovery and password reset | Vertical |
| Nguyễn Thanh Sơn (B22DCAT247) | OS command injection, XXE | JWT, OAuth | Context-dependent |

Nguyễn Hồng Giáp does not take JWT, MFA, or OAuth. Đặng Đức Tài and Nguyễn Thanh Sơn do not take XSS, SSTI, password-based authentication, session authentication, horizontal access control, or IDOR.

Published `main` (`9726057`, PR #2) adds `ANALYZER_MODE=family`. That mode runs `RuleAnalyzer` plus the registry in `backend/app/infrastructure/analyzers/registry.py`: `sql_injection`, `nosql_injection`, `mfa`, `password_reset`, and `vertical_access_control`. All five belong to Đặng Đức Tài. `FAMILY_REVIEW=llm` adds one Ollama review with the prompt in `backend/app/prompts/`. `FamilyAnalyzer` accepts a `Retriever`, and `main.py` does not pass one, so retrieval is not running. SQL injection and NoSQL injection keep that retriever unset. A `rag_topic` string on those classes does not add a corpus. MFA, password reset, and vertical access control are the families that use RAG with the LLM. Their notes stay out of `backend/data/knowledge/authentication/`.

Burp **Run Security Test** enables XSS, Command Injection, XXE, SSTI, Authentication Logic and Horizontal IDOR when their catalog capability is `supported_now`. Command Injection accepts all normalized query, form and JSON values; names only affect priority. The backend sends a fresh baseline and two output probes, then runs three interleaved one-second timing/control pairs when output is not confirmed. The total request budget is nine; Qwen cannot supply payload text. XXE requires an XML body and a loopback target, sends one baseline, an internal-entity control and two independent external-entity probes, and confirms only when both unique loopback callbacks arrive. It never reads local files or sends arbitrary shell commands. See [XXE lab guide](docs/xxe_active_testing.md), [ADR 002](docs/adr/002-rag-scope-and-next-injection-family.md) and [ADR 004](docs/adr/004-family-dispatch-and-multi-request-analysis.md). ADR 004's `?family=` parameter and sequence endpoint remain a proposal.

Password-based and session retrieval is the RAG pattern to copy. It lives in `backend/app/rag/`, `backend/app/api/authentication.py`, `POST /api/v1/authentication/retrieve`, and `POST /api/v1/authentication/analyze`. Each note file is one passage. The index is a local FAISS `IndexFlatIP` over `BAAI/bge-small-en-v1.5`. Do not create `backend/app/infrastructure/vectorstore/`. Do not call that index a vector database. Do not add MFA, JWT, OAuth, or authorization notes to those files. This pattern is Nguyễn Hồng Giáp's and is not in published `main` yet.

The shared Burp job UI, `POST /api/v1/analyze`, and the Finding schema stay frozen. A new family does not get its own backend process and does not change those DTOs. `RAGAnalyzer` stays a placeholder and is not enabled on `/api/v1/analyze`.

## Extension points

### Injection

1. Reuse the existing Ollama client, prompt builder, structured-output parser, and mapper.
2. Never pass raw model text around the parser or into the public Finding model.
3. Keep LLMAnalyzer as orchestration only; CandidateSelector selects and orders
   reflected inputs by score, source group, then original normalized index.
   EvidenceSelector then chooses at most five occurrences per input; prompt,
   grounding, and public Finding must use the same selected set.
4. Preserve the preflight model-call limit and fake-client failure/grounding tests.
5. SSTI enters through `backend/app/api/ssti_active.py` where that module is present. SQL injection and NoSQL injection follow the family rule-and-prompt shape and do not take a retriever.

### Authentication and Broken Access Control

1. Copy the shape of `backend/app/rag/` for the families in your row: short logic notes, your own index, one retrieval, one grounded LLM call.
2. Leave `backend/data/knowledge/authentication/` to password-based and session authentication.
3. For MFA, password reset, and vertical access control, attach retrieval on the existing `FamilyAnalyzer` retriever argument. Do not complete `RAGAnalyzer` to put retrieval on `/api/v1/analyze`.
4. Test retrieval and empty or unsupported observations. A hypothesis stays inside the notes retrieved for that request.
5. Do not modify the analyze router, the Java DTOs, or `/api/v1/analyze` to fit a provider-specific response.

Injection does **not** use retrieval: XSS and SSTI drive the local model with a system
prompt, SQLi and NoSQLi stay on rules and prompts. RAG lives in two places and the indexes
are never mixed. Đặng Đức Tài's half is `backend/app/rag/` (BM25 and dense retrievers,
corpus under `app/rag/corpus/`) for MFA, password reset and vertical access control. Nguyễn
Hồng Giáp's half serves password-based, session and horizontal IDOR from
`backend/app/rag/auth_*` and `authorization_*`, with corpora and FAISS indexes under
`backend/data/` and its own routes. Do not create
`backend/app/infrastructure/vectorstore/`. `RAGAnalyzer` stays a placeholder raising
`NotImplementedError` and is never enabled on `/api/v1/analyze`. Nobody changes the router,
the Java DTOs or `/api/v1/analyze` to fit a provider-specific response. The next injection
family after XSS is **SQLi**. See
[ADR 002](docs/adr/002-rag-scope-and-next-injection-family.md).

At v0.0 `ANALYZER_MODE` accepts `rule`, `mock`, `llm`, `llm_context`, or `family`.
`family` runs RuleAnalyzer plus the registered family analyzers
(`infrastructure/analyzers/registry.py`). `FAMILY_REVIEW` accepts `none`, `llm` or `rag`:
`llm` adds the Ollama review step, `rag` adds the bundled knowledge base with one retriever
per family via `knowledge_base_retrievers()`. Document new weaknesses in
`docs/family_analyzers.md`. New families subclass `FamilyAnalyzer`, declare
`weaknesses`/`allowed_cwes`, add a prompt in `app/prompts/` and labelled cases in
`tests/fixtures/cases/<family>/`. Per-family dispatch from Burp and multi-request analysis
are proposed in
[ADR 004](docs/adr/004-family-dispatch-and-multi-request-analysis.md).

## Java extension responsibilities

`InfiniteMonkeyContextMenu` accepts exactly one Proxy HTTP History pair, including
right-clicks in its Request/Response viewer. Multi-select does not submit.
`AnalysisSubmissionService` creates a UUID `AnalysisJob` for the pair and updates
`QUEUED → ANALYZING → COMPLETED|FAILED`. Queue-full, missing-response, body-limit,
timeout, transport, and invalid-response conditions belong to that job and must not
freeze or crash Burp.

`InfiniteMonkeyTab` displays Method, URL, Status, Findings, then the selected job's
Request/Response viewers, finding list and detail. `Clear` resets the current view;
`Clear History` confirms and deletes all in-memory jobs. A request without a captured
response stays visible but cannot be sent to the current backend contract and is Failed.
`Completed` with zero findings is valid and must say so.
The table is in-memory and bounded. Unload stops the worker, closes the client,
deregisters the menu/tab, and prevents later UI updates.

## Code and review rules

- Java classes use PascalCase; methods/variables camelCase; packages lowercase. Python modules/functions use snake_case and classes PascalCase.
- Use constructor injection and explicit types. Avoid global mutable state and silent fallbacks.
- Log job IDs, stages, duration, and error types. Never log raw traffic, cookies, authorization headers, passwords, API keys, or full query strings.
- Add tests for new domain/application behavior and contract tests when the wire boundary changes.
- Keep provider SDKs in adapters. Do not import them into domain or API code.
- Keep PRs focused. A contract change updates OpenAPI, fixtures, both consumers, tests, and documentation together.
- Small fixes keep v0.0. A milestone that changes product capability may bump the version after team agreement.
- From AI-07 onward, every AI pipeline step requires a focused test run, the full offline
  backend suite, lint/format checks, and a review of data flow, failure behavior, resource
  limits, secret exposure, runtime wiring, and stale tests/docs. Record step-specific
  decisions and verification in ignored `plan/`; update `docs/` only with consolidated state.

## Environment and checks

Python: 3.12. Java: JDK 21+. Montoya API: 2025.2. Maven is supplied by
`burp-extension/mvnw.cmd`; no system Maven installation is required.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Push-Location backend
..\.venv\Scripts\python.exe -m pytest tests -q
..\.venv\Scripts\python.exe -m ruff check .
..\.venv\Scripts\python.exe -m ruff format --check .
Pop-Location
cd burp-extension
.\mvnw.cmd spotless:check package
```

Run with `ANALYZER_MODE=rule` (default), `mock`, or `llm`; `.env` is not loaded automatically.
The llm mode reads `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_TIMEOUT_SECONDS` at startup.
The Burp JAR is `target/infinite-monkey-0.0.jar`. Manual Burp smoke testing is
required before tagging: right-click in History or its message viewers creates one row,
multi-select creates none, Clear and Clear History have distinct behavior, offline
backend produces Failed, zero findings render clearly, and Burp remains
responsive.

## Changes requiring team review

Discuss and document any change to the frozen contract, `Analyzer` signature,
`LLMClient`/`Retriever` ports, dependency direction, job lifecycle, or sensitive-data
handling before merging. Add an ADR or update the handoff document. Do not solve a
provider-specific problem by quietly changing shared output.
