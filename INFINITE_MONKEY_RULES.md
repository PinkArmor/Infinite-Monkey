# Infinite Monkey — Team Rules and Architecture

Version: **v0.0**. This is the current implementation guide. The local `plan/`
directory contains working notes and is intentionally excluded from GitHub.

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
history entry automatically and does not send probes in v0.0.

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
not establish XSS detection accuracy. RAG, vector database, database, report exporter and automatic exploit generation
are not implemented.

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

The only analysis endpoint is `POST /api/v1/analyze`. The request is one
`HttpTransaction` with `request` and `response`; headers and parameters are
`dict[str, str]`, body is `string | null`, and response status is 100–599.

Success:

```json
{"status":"success","findings":[]}
```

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

## Extension points for the other two members

### AI/LLM member

1. Reuse the existing Ollama client, prompt builder, structured-output parser, and mapper.
2. Never pass raw model text around the parser or into the public Finding model.
3. Keep LLMAnalyzer as orchestration only; CandidateSelector selects and orders
   reflected inputs by score, source group, then original normalized index.
   EvidenceSelector then chooses at most five occurrences per input; prompt,
   grounding, and public Finding must use the same selected set.
4. Preserve the preflight model-call limit and fake-client failure/grounding tests.

### Authentication and Authorization members (RAG scope)

The two remaining members own the **Authentication** and **Authorization** modules.
Following `plan/plan1.md`: **Member 2 — Authorization/BFLA** (HTTP method/parameter
manipulation, Maker-Checker bypass) and **Member 3 — Authentication** (JWT, OTP/MFA,
login-step skipping).

The Injection/XSS module (maintainer) does **not** use retrieval; it drives the local
model with a system prompt and evaluates the constrained output. RAG belongs to these
two modules, which apply it (corpus, ingestion, chunking, retrieval):

1. Create `backend/app/infrastructure/vectorstore/` and implement `Retriever.retrieve(query: str, top_k: int = 5) -> list[str]` there.
2. Create `backend/app/rag/` for ingestion, chunking, and corpus code.
3. Complete `RAGAnalyzer`, injecting both `LLMClient` and `Retriever`, when a module needs it.
4. Test top-k, empty retrieval, malformed documents, and retrieval failures.

RAGAnalyzer deliberately raises `NotImplementedError` and is not enabled; there is no
runtime RAG mode. Authentication and Authorization are `future` in the Bug Boundary
catalog. Neither member should modify the router, Java DTOs, or `/api/v1/analyze` to fit a
provider-specific response. The next injection family after XSS is **SQLi**. See
[ADR 002](docs/adr/002-rag-scope-and-next-injection-family.md).

At v0.0 `ANALYZER_MODE` accepts `rule`, `mock`, `llm`, `llm_context`, or `family`.
`family` runs RuleAnalyzer plus the registered family analyzers
(`infrastructure/analyzers/registry.py`); `FAMILY_REVIEW=llm` adds the Ollama review
step and `FAMILY_REVIEW=rag` adds the BM25 knowledge base (`app/rag/`,
`infrastructure/vectorstore/`), one retriever per family. Document new weaknesses in
`docs/family_analyzers.md`. New families subclass `FamilyAnalyzer`, declare `weaknesses`/`allowed_cwes`, add a
prompt in `app/prompts/` and labelled cases in `tests/fixtures/cases/<family>/`. Per-family
dispatch from Burp and multi-request analysis are proposed in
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
