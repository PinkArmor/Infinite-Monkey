# Infinite Monkey handoff for Freebuff / DeepSeek agents

This file is the first document a replacement coding agent should read before editing Infinite Monkey. It is written for a fresh agent with no chat history.

## Project state in one paragraph

Infinite Monkey is a Burp Suite extension plus a local FastAPI backend. Burp captures a selected HTTP transaction from Proxy HTTP history, sends it to the backend, and renders passive findings, active XSS plans/runs, browser verification, and bypass-loop results. The backend currently supports rule/mock analyzers, Ollama/Qwen-powered passive XSS analysis, technology fingerprinting, active XSS probing, headless browser verification through Playwright, and a bounded bypass loop. The current engineering problem is not “add one more payload”; it is to refactor the active/bypass XSS payload-family logic into a central catalog/selector so the system chooses payload families from observed context instead of patching each lab case manually.

## Absolute paths

- Repo root: `D:\do_an`
- Backend: `D:\do_an\backend`
- Burp extension: `D:\do_an\burp-extension`
- Current detailed handoff: `D:\do_an\docs\agent_handoff_freebuff.md`
- Local XSS notes, not runtime code: `D:\do_an\plan\blog_xss_ahihi.md`

## Agent startup protocol

1. Start in `D:\do_an`.
2. Read `AGENTS.md` first. It tells you to use CodeGraph when the `.codegraph/` index exists.
3. Read this file fully before making changes.
4. Run `git status --short` and treat the working tree as intentionally dirty unless the user says otherwise. Do not clean, reset, or delete files just to make the tree neat.
5. Before editing backend code, use CodeGraph or the local CodeGraph CLI to inspect call flow:

```powershell
D:/do_an/.tools/codegraph/current/bin/codegraph.cmd explore "question or symbols" --path D:/do_an
```

6. If CodeGraph is unavailable, use `rg` and direct reads, but mention that CodeGraph was unavailable.
7. Run focused tests for the changed area, then broader backend tests when behavior changes.

## How to start local services

Start Ollama:

```powershell
Set-Location D:\do_an
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\do_an\backend\scripts\start_ollama.ps1 -Action start -Model qwen3.5:2b
```

Stop Ollama:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\do_an\backend\scripts\start_ollama.ps1 -Action stop
```

Run backend for normal Burp usage:

```powershell
Set-Location D:\do_an
$env:ANALYZER_MODE = "llm_context"
$env:LLM_BASE_URL = "http://127.0.0.1:11434"
$env:LLM_MODEL = "qwen3.5:2b"
$env:LLM_TIMEOUT_SECONDS = "120"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Run backend tests:

```powershell
Set-Location D:\do_an\backend
..\.venv\Scripts\python.exe -m pytest tests -q --tb=short
```

Run active XSS local lab if needed. Avoid ports in excluded Windows ranges; use `9001` only if available:

```powershell
Set-Location D:\do_an\backend
..\.venv\Scripts\python.exe -m uvicorn scripts.xss_active_lab:app --host 127.0.0.1 --port 9001
```

If a port bind fails, inspect:

```powershell
Get-NetTCPConnection -LocalPort 8000,9001,11434 -ErrorAction SilentlyContinue |
    Select-Object LocalAddress,LocalPort,State,OwningProcess
netsh interface ipv4 show excludedportrange protocol=tcp
```

Build Burp extension JAR:

```powershell
Set-Location D:\do_an\burp-extension
$env:JAVA_HOME = "C:/Program Files/Java/jdk-21"
.\mvnw.cmd "-Dmaven.repo.local=D:/do_an/.tools/m2" spotless:apply package -q
```

Load this JAR in Burp:

```text
D:\do_an\burp-extension\target\infinite-monkey-0.0-shaded.jar
```

Use the shaded JAR, not the plain JAR, because Burp needs dependencies packaged into the extension.

## Main runtime flow

```text
Burp Proxy HTTP history
  -> right-click Send to Infinite Monkey
  -> Java extension extracts full request/response/service
  -> POST /api/v1/analyze
  -> backend analyzer returns Finding[] plus scope/technology metadata
  -> UI renders job row, request/response, findings, active controls
```

Active XSS flow:

```text
Selected transaction in Infinite Monkey
  -> Create Active Plan
  -> backend creates candidate inputs and safe payload catalog
  -> Run Active Agent
  -> XssActiveService sends bounded safe probes
  -> result is possible_xss_needs_browser_verify, harmless_encoded_reflection, active_reflection_evidence, etc.
  -> optional Browser Verification or Bypass Loop
```

Browser verification flow:

```text
Completed active run
  -> QwenBrowserPayloadGenerator proposes execution payloads
  -> validate_payload_candidate checks placeholder, parameter, signal shape
  -> fallback_payload_candidates provides deterministic fallback payloads
  -> PlaywrightBrowserRunner opens baseline and attack URLs
  -> signal handlers collect console/window/dialog/pageerror
  -> DOM marker alone never confirms XSS
  -> confirmed_xss requires attack execution signal with no baseline execution signal
```

Bypass loop flow:

```text
Completed active run eligible for bypass
  -> QwenBypassPayloadGenerator proposes payloads from prompt facts
  -> duplicate fingerprint/primitive checks avoid repeated attempts
  -> BrowserPayloadAttemptExecutor executes each accepted candidate
  -> fallback payloads run after Qwen budget
  -> confirmed_by = qwen or fallback only when browser runtime sees execution signal
```

## Important backend files

- `backend/app/main.py`: app wiring, analyzer mode selection, routers, error mapping.
- `backend/app/api/analyze.py`: `/api/v1/analyze` contract used by the Burp extension.
- `backend/app/api/xss_active.py`: active plan/run/browser verification API endpoints.
- `backend/app/api/xss_bypass.py`: bypass run API endpoints.
- `backend/app/infrastructure/analyzers/llm_context_analyzer.py`: current preferred passive AI analyzer for XSS context.
- `backend/app/services/xss_active_service.py`: safe active probe planning and run execution.
- `backend/app/services/xss_browser_verification_service.py`: Qwen browser verification, payload validation, deterministic fallback payloads, Playwright runtime signal checks.
- `backend/app/services/xss_bypass_service.py`: Qwen bypass loop, prior-attempt feedback, duplicate detection, fallback execution.
- `backend/app/features/reflection_context_classifier.py`: low-level response-context classifier for HTML text/attribute/JS/URL/unknown.
- `backend/app/services/xss_test_policy.py`: policy/hypothesis selection for LLM-02 style planning.
- `backend/app/services/xss_test_planner.py`: model-assisted planning from grounded evidence.
- `backend/app/prompts/xss_test_plan_prompt_builder.py`: prompt/schema for test planning.
- `backend/app/domain/models/xss_active.py`: active, browser verification, bypass models and signal enums.
- `backend/app/observation/*`: request/response observation, technology fingerprinting, target metadata.
- `backend/app/correlation/*`: input/response correlation and context evidence.

## Important Burp extension files

- `burp-extension/src/main/java/contextmenu/InfiniteMonkeyContextMenu.java`: context menu entry points from HTTP history and message viewers.
- `burp-extension/src/main/java/http/HttpTransactionExtractor.java`: extracts request/response/service into backend contract.
- `burp-extension/src/main/java/http/AiHttpClient.java`: backend HTTP client and timeout behavior.
- `burp-extension/src/main/java/service/AnalysisSubmissionService.java`: job queue, submit/cancel/clear state, backend calls.
- `burp-extension/src/main/java/ui/InfiniteMonkeyTab.java`: main UI, job table, actions, browser verification and bypass rendering.
- `burp-extension/src/main/java/ui/AnalysisTableModel.java`: job table model.
- `burp-extension/src/main/java/ui/FindingDetailPanel.java`: details/finding rendering.
- `burp-extension/src/main/java/model/*`: Java DTOs matching backend API responses.

## Current known problem

The payload family logic is not yet centralized. It is currently split across:

- `xss_active_service.py` safe probe `PAYLOADS`
- `xss_browser_verification_service.py` Qwen prompt, validation, fallback payloads, browser runner
- `xss_bypass_service.py` Qwen bypass prompt, payload family catalog, duplicate primitive logic, fallback execution
- `reflection_context_classifier.py` context labels
- `xss_test_policy.py` hypothesis policy
- `plan/blog_xss_ahihi.md` human notes that are not runtime code

This causes bad behavior: Qwen often repeats generic `<svg onload>` or `<img onerror>` payloads even when the correct family is an attribute-boundary event such as:

```text
" onmouseover="console.log('__TOKEN__')" x="
```

The next design step should not add another one-off fallback. Build a central payload-family catalog and selector.

## Recommended next task

Create a central module, probably:

```text
backend/app/services/xss_payload_catalog.py
```

It should model payload families as data:

```text
family_id
contexts
preconditions
payload_templates
expected_signal
requires_interaction
browser_events_to_trigger
when_to_try
when_to_stop
```

Minimum families:

```text
html_text_tag_execution
html_attribute_boundary_event
javascript_string_breakout
script_block_breakout
url_javascript_scheme
block_tag_breakout
encoding_differential
dom_insert_payload
multi_reflection_payload
```

Then change services to consume the catalog:

```text
XssActiveService
  -> safe probe catalog only

XssBrowserVerificationService
  -> browser payload candidates from catalog + Qwen mutations

XssBypassService
  -> selector chooses families from active evidence and prior signals
  -> Qwen mutates inside selected families, not free-form generic payloads
```

## Confirmation rules

Never claim confirmed XSS from prose, Qwen reasoning, DOM marker, or reflected payload text alone.

A browser confirmation requires:

```text
baseline execution signal = false
attack execution signal = true
signal type in console_marker/window_marker/dialog_marker
fresh token appears in the signal
```

`dom_marker=true` means payload appeared in rendered DOM. It is evidence, not execution.

## Testing map

Focused backend tests:

```powershell
Set-Location D:\do_an\backend
..\.venv\Scripts\python.exe -m pytest tests/test_xss_active_api.py tests/test_xss_browser_verification_api.py tests/test_xss_bypass_api.py -q --tb=short
```

Full backend tests:

```powershell
Set-Location D:\do_an\backend
..\.venv\Scripts\python.exe -m pytest tests -q --tb=short
```

Java tests/build:

```powershell
Set-Location D:\do_an\burp-extension
$env:JAVA_HOME = "C:/Program Files/Java/jdk-21"
.\mvnw.cmd "-Dmaven.repo.local=D:/do_an/.tools/m2" test package -q
```

## Manual Burp recheck flow

1. Start Ollama.
2. Start backend with `ANALYZER_MODE=llm_context`.
3. Open Burp and load `infinite-monkey-0.0-shaded.jar`  or `infinite-monkey-0.0.jar` if code changed in Java.
4. Open target through Burp Browser.
5. In Proxy -> HTTP history, right-click the selected request -> Send to Infinite Monkey.
6. Confirm passive Analysis result.
7. Create Active Plan.
8. Run Active Agent.
9. If eligible, run Browser Verification or Bypass Loop.
10. Inspect output: Qwen proposals, fallback attempts, baseline signals, attack signals, final verdict.

## Rules for the replacement agent

- Preserve `/api/v1/analyze` output contract unless the user explicitly approves a contract change.
- Keep Burp UI responsive; backend calls must remain async/background from the extension perspective.
- Keep active testing bounded; request budget and model-decision budget matter.
- Prefer deterministic backend selection over trusting LLM prose.
- When fixing XSS payload behavior, add/update tests before asking the user to manually recheck.
- Do not delete existing plan/docs/eval files unless the user explicitly asks and the blast radius is known.
- Do not push to GitHub unless the user explicitly requests it in that turn.

## Current handoff question to answer before coding

The user is worried the bypass loop is too generic and lab-specific fixes are accumulating. Before writing code, the next agent should explain a design for central payload-family catalog/selector and identify which current hardcoded payload logic will move into it.
