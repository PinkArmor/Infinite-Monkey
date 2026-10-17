# ADR 003 — Central payload catalog and deterministic selector for active XSS

Date: 2026-10-05. Version remains v0.0.

## Context

The active-XSS path currently has three separate payload mechanisms:

- `xss_active_service.py` carries five hard-coded inert probe templates.
- `xss_browser_verification_service.py` asks the model to invent payload
  candidates (`XSS_BROWSER_VERIFICATION_PAYLOADS_V1`) and falls back to six
  hard-coded payloads.
- `xss_bypass_service.py` runs a separate model-authored bypass loop.

The browser verifier then filters model output with literal regexes
(`_payload_matches_expected_signal`, `_has_executable_payload_shape`) that reject
any obfuscated, no-parentheses or encoded variant. The execution space is
effectively two tag primitives times three markers, and the prompts tell the
model to give up when it expects encoding. That is enough to flag a reflection
but not enough to prove real exploit value.

The engineering problem is not "add more payloads". It is to model the payload
families as data, select them deterministically from the reflection context, and
let the browser stay the only arbiter of execution.

## Decision

1. **One payload catalog.** A central catalog lives at
   `backend/app/services/xss_payload_catalog.json` (data) with a loader at
   `backend/app/services/xss_payload_catalog.py` (validation, emitter
   vocabulary, transform chain, selector). Family shape:
   `id, name, contexts, preconditions, representatives, transforms,
   when_to_try, when_to_stop, deferred, priority, source`. Each family carries
   one or two `representatives` with
   `id, emitter, expected_signal, payload_template, requires_interaction,
   browser_events, order`.

2. **The main axis is the payload family, not the output context.** Family ids
   follow the numbered payload sections of the local design blog
   (`plan/blog_xss_ahihi.md`, "2. Testing & Payloads"). `contexts` is only a
   lookup index: one context maps to many families. The PortSwigger cheat sheet
   is a source the model may mine to enrich variants *inside* a given family; it
   is not an axis of its own.

3. **Encoding and filter bypass are a transform layer, not families.** The blog
   filter/sanitizer sections and the cheat-sheet encoding/obfuscation material
   become an ordered transform chain applied to a representative payload, tried
   only after the plain representatives of a family fail.

4. **Deterministic selection first; the model only proposes variants inside a
   labelled family.** A selector maps context plus prior attempt outcomes to an
   ordered list of `(family, representative, transform)` attempts. The model may
   suggest additional candidates constrained to the chosen family's label, but
   it never decides whether exploitation succeeded.

5. **The browser stays the only arbiter.** Confirmation still requires
   `attack_hit and not baseline_hit`, an execution signal in
   `{console, window, dialog}`, and a fresh runtime token inside that signal.
   The catalog uses a `{token}` template variable; the runtime token still must
   appear verbatim inside the execution signal.

6. **Attempt outcomes are a fixed enum** so the loop is auditable:
   `NOT_REFLECTED | REFLECTED_UNCHANGED | REFLECTED_ENCODED | EXECUTED`.
   `EXECUTED` stops the run; `REFLECTED_ENCODED` advances the transform chain for
   the same representative; otherwise the selector moves to the next
   representative, then the next family.

7. **Scope of v1 families (reflected/injection only).** Kept: HTML text/simple
   tag, block tag breakout, HTML attribute/inline, URL/source attribute, script
   tag, event handler, pseudo-handler `javascript:`, JS string injection, JS
   escape bypass, JS logical block, script block breakout, multi-reflection, DOM
   insert, DOM resource request, `iframe.src`/`setAttribute`, event-handler-less,
   agnostic event handler, body/page-level event, less-known tags, encoded error.
   Deferred to a later revision via `deferred: true`: postMessage, file upload,
   XML/XHTML, client-side template injection, CRLF/header-to-XSS, mobile-specific
   events, second-order, stored-XSS render surfaces.

8. **The old payload mechanisms are deleted, not wrapped.** The
   `XSS_BROWSER_VERIFICATION_PAYLOADS_V1` generator, the six hard-coded
   fallbacks, the literal-regex shape filters, and the old
   `XSS_ACTIVE_BYPASS_PAYLOAD_LOOP_V1` prompt are replaced by the catalog and
   selector. The five existing inert probes are kept as a separate detection
   phase, relabelled "detection probe", and move into the catalog data.

9. **Contract impact.** The external endpoint shape stays
   (`/api/v1/xss/active/plans|runs`, `/api/v1/xss/browser-verifications`,
   bypass/fuzz). New catalog fields (family id, transform id, extra signals) are
   additive; the Java client ignores unknown fields. No new value is stuffed
   into the free-text `explanation` field. `docs/api_contract_v0.0.md` is updated
   with the same change.
10. **What the payload planner model may see.** The bypass planner is fed the
    real HTTP exchange, not just abstract status strings: request
    `method/url/parameters/headers/body` and a bounded window of the raw response
    body around each reflected marker (default ±600 characters, 1200 characters
    total), together with the ACTIVE-01 evidence statuses and the selector's
    family list. Representative `payload_template` text is never placed in the
    prompt — a small model echoes literal examples verbatim, which is what
    produced repeated dead payloads before this revision. Sensitive request
    headers (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`) are
    redacted. The exchange is attacker-influenced data and stays inside the
    untrusted-facts block of the prompt.

## Consequences

- `XSS_BROWSER_VERIFICATION_PAYLOADS_V1`, `fallback_payload_candidates`,
  `_payload_matches_expected_signal` and `_has_executable_payload_shape` are
  removed once the selector is wired. Until that wiring lands the old code is
  transitional, not a supported alternative.
- The catalog is data, so adding a family or a transform is a JSON edit plus a
  test, not a prompt edit.
- `user_confirmed` stays as a UI gate. The origin allowlist stays as browser
  containment and moves to configuration. Neither is expressed as "ethics"
  text inside a payload prompt.
- Browser execution remains headless-only (`mode: "headless"`) in this revision.
- Payload quality is validated against the standard labs (PortSwigger, DVWA) in
  the loop phase; representatives are expected to change as labs are covered.

## Status

Accepted. ADR 003 records the direction; the catalog module, selector wiring,
old-path deletion and tests are implementation work tracked in
`plan/xss_active_guardrail_redesign.md`.
