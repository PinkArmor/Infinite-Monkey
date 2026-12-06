# ADR 006 — `BugBoundary.suggested_family` grows from four to eight values

Date: 2026-12-07. Version remains v0.0. Author: Đặng Đức Tài.

Status: applied on `fix/tai-progress-hardening`. The other two members review it when the
branch is merged into `main`; see "Not decided here".

## Context

`docs/contracts/analyze-v0.0.openapi.json` is the frozen snapshot of `POST /api/v1/analyze`
and of every schema it lists. `backend/tests/test_frozen_contract.py` compares the snapshot
with the OpenAPI document the application generates and fails on any drift.

The snapshot listed four values for `BugBoundary.suggested_family`, the field of the triage
response that tells the Burp dialog which test to preselect:

    xss, ssti, authentication_logic, authorization_logic

Two commits widened the Python model without updating the snapshot:

- `169964d` (2026-11-30) added `os_command_injection` and `xxe`;
- `d0fb1a2` (2026-12-01) added `jwt_oauth` and `context_access_control`.

Since the merge of `feature/son-injection-active-testing` (`e3c6328`, 2026-12-05) the backend
suite has reported one failure, `test_openapi_matches_frozen_v00_contract`, and nothing else.
`PROJECT_HANDOFF.md` section 3.1 lists the two ways out: update the `BugBoundary` part of the
snapshot, or take `BugBoundary` out of the frozen test.

## Decision

1. Update the snapshot. `BugBoundary.suggested_family` now lists the eight values of the
   model, in the model's order:

       xss, ssti, os_command_injection, xxe, authentication_logic, jwt_oauth,
       authorization_logic, context_access_control

2. Do not touch `backend/tests/test_frozen_contract.py`. The test is not relaxed, skipped or
   narrowed, and `BugBoundary` stays under it.
3. Change nothing else in the snapshot. The diff adds the four values to that one enum.

## Why the snapshot and not the test

- The change is additive and already shipped: four families that the dialog can run need a
  value to be suggested with. Removing the values would break the triage of those families.
- `POST /api/v1/analyze`, `HttpTransaction`, `Finding` and `Evidence` are byte-identical to the
  snapshot. The drift is confined to one enum of the triage response.
- Taking `BugBoundary` out of the test would stop the test from catching the next change to the
  triage response, which is the reason the schema was put under it.

## Compatibility

- Java consumer: `model/BugBoundaryResult` reads `suggested_family` as a `String`, and
  `SecurityTestDialog` maps the eight values to actions. No Java change is needed.
- An extension built before `169964d` receives a value it does not know for the four new
  families; it shows the planner without a preselected test. Nothing fails.
- The five passive families (`sql_injection`, `nosql_injection`, `mfa`, `password_reset`,
  `vertical_access_control`) are not values of this field. They are offered through the
  recommendation list of ADR 005, which does not go through `suggested_family`.

## Verification

Measured on 2026-12-07, branch `fix/tai-progress-hardening`, from `backend/`:

    ../.venv/bin/python -m pytest tests -q

Before this ADR: 1494 passed, 19 skipped, 1 failed. The result after it is recorded in
`docs/do-luong/2026-12-07/ket_qua.md`, section A.

## Not decided here

- Whether the five passive families should become values of `suggested_family`.
- `docs/api_contract_v0.0.md` requires a change of the frozen contract to be discussed by the
  group. This ADR records the decision taken on one branch; Nguyễn Hồng Giáp and Nguyễn Thanh
  Sơn confirm or amend it at merge time.
