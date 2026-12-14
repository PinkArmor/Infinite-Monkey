# ADR 007 — A model choice that cannot be used never ends a run

Date: 2026-12-07. Version remains v0.0. Author: Đặng Đức Tài.

Status: applied on `fix/tai-progress-hardening`. Five of the six changes are in services
owned by Nguyễn Hồng Giáp and Nguyễn Thanh Sơn; they review them when the branch is merged.

## Context

On 2026-12-07 the eight families that had no per-case measurement were run on the local labs
(115 labelled cases, `docs/do-luong/2026-12-07/`). Before any change: 38 of 57 vulnerable
routes ended as Confirmed, and none of the 58 patched or benign routes did. Every one of the
19 misses was traced in the raw logs. None was a wrong verdict on evidence the backend had;
in each the run stopped before the evidence was collected:

| Family | Misses | What stopped the run |
|---|---|---|
| XSS | 4 | The model asked for bypass at its first decision, the policy rejected the request (`BYPASS_NOT_GROUNDED`) and the run ended there. Neither Confirm Execution nor Try Bypass Payloads was enabled afterwards. |
| XSS | 1 | The reflection sat inside a script block with quotes escaped. The model's payloads and the single catalog fallback only tried to close the string. |
| OS command injection | 6 | Triage reported `Uvicorn` as the only technology. The planner treats a hint without a platform as POSIX, so a `cmd.exe` target only ever received POSIX probes. |
| JWT and OAuth 2.0 | 2 | The analysis ranked the right mechanism first (`jwt_weak_hmac_or_alg_confusion`, `jwt_header_injection`); the planner model picked `jwt_alg_none` and only that candidate ran. |
| Context-dependent access control | 2 | Same pattern: the analysis ranked `context_state_transition_bypass` and `context_route_or_method_override`; the planner picked `context_workflow_step_skip`. |
| Authorization (horizontal) | 3 | One run sent nothing because the model named a candidate that is not on offer. Two runs read another user's object, and Confirm Execution answered "not confirmed" because the model returned no usable judgment. |
| Authentication | 1 | The unprefixed `/login` of the lab's Python core is not a path the active service knows. Not changed here. |

The common cause is the one chapter 3 already reports for the review layer: when the model
may veto a step, a wrong or unusable answer silently removes a result.

## Decision

The model keeps choosing from lists the backend builds. What changes is what happens when
its choice cannot be used.

1. **XSS active run.** A bypass request rejected as `BYPASS_NOT_GROUNDED` or
   `EVIDENCE_ID_NOT_FOUND` no longer ends the run. The run continues with the fresh-token
   verification, the path `REQUEST_VERIFICATION` takes. The rejection stays in the trace.
2. **XSS browser payloads.** The catalog fallback is a list of up to six templates instead
   of one: the first family of the observed context as before, then the click-free
   representatives of the other families of every observed context. `MAX_FALLBACK_PAYLOADS`
   was already six; only one was ever produced.
3. **OS command injection.** When the technology hint names no platform, a silent first
   probe is followed by the first probe of the other platform, and a marker from that
   platform earns its confirming probe. If no output marker appears, the first timing pair
   uses the first platform's delay and, when that pair shows no delay, the two remaining
   pairs use the other platform's. The budget stays nine requests. The fallback delay
   (`&waitfor /t 1 imciwait`) and its control (`&ver`) are unknown commands in a POSIX shell
   and redirect nothing, so sending them to the wrong platform leaves nothing behind. A hint
   that names a platform behaves exactly as before.
   The timing check itself is now scheduled by rule. The model used to be asked whether to
   run it and could answer "stop". With the fallback probe in the output evidence it gave
   that answer on four vulnerable blind routes of the POSIX labs in the first re-measurement
   (`raw/B_os_command_injection_sau1.*`), and on three `cmd.exe` routes in the baseline.
   The check sends fixed delay and control payloads inside the confirmed budget, and it is
   the only test for blind injection, so the model is no longer consulted at that step.
4. **JWT/OAuth and context-access plans.** The candidate of the highest-ranked analysis
   hypothesis that has a candidate is the one that runs; without such a hypothesis the
   planner's pick stands. The planner's variants go first and the candidate's remaining
   variants follow, up to the existing limit of three
   (`app/services/active_plan_alignment.py`).
5. **Authorization run.** A decision that names a candidate id not on offer is treated like
   the existing citation and variant mismatches: the requests built from the retrieved
   notes are sent. A model that returns no parseable answer still sends nothing
   (`test_qwen_failure_does_not_send_the_hardcoded_order` is unchanged).
6. **Authorization confirm.** A usable judgment decides as before, including "not a real
   bug". When no usable judgment comes back, the replay decides: confirmed only if it
   returned another user's object.

One display rule changes with them: `JobSummary.verification` shows Not confirmed, not Needs
verification, for the two SSTI outcomes in which nothing evaluated the probe
(`no_template_signal`, `reflected_not_evaluated`).

## Not changed

- No rule, threshold or prompt of the five rule-based families.
- No knowledge note and no index.
- The request budgets: XSS 5 probes, command injection 9 requests, three variants for the
  RAG families.
- The frozen `/api/v1/analyze` contract and every response schema.
- The authentication active service and the lab paths it recognises.

## Consequences

- Requests per run go up where a run used to stop early: XSS runs that were stuck now send
  the verification probe; a browser check may load up to nine pages instead of four; a
  command-injection run against an unnamed platform may send a fourth output probe.
- The numbers measured after these changes are in-sample by construction: the changes were
  made after reading the misses of these exact cases. Both columns are reported in
  `docs/do-luong/2026-12-07/ket_qua.md`; only the "before" column is a measurement of the
  system as it was.
- A command-injection run without an output marker always sends its six timing requests;
  before, a "stop" answer from the model ended it after three.
- Tests: `test_command_injection_active.py` gains four tests for the unnamed platform and
  the test that pinned the model's "stop" now asserts the timing check runs;
  `test_xss_active_api.py` and `test_xss_browser_verification_api.py` are updated where they
  pinned the old stop and the single fallback.

## Not decided here

- Whether triage should fingerprint the operating system, which would make change 3 rarely
  needed.
- Whether the authorization run should also send its requests when the model returns no
  parseable answer.
- Evaluator weaknesses found while reading the code and not triggered in this measurement:
  the context-access evaluator accepts `"status":"ok"` of a public page as a bypass signal,
  and the JWT/OAuth replay variant resends a valid request twice.
