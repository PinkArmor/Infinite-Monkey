# ADR 001 — Preserve duplicate headers for the injection slice

Date: 2026-09-08. Version remains v0.0.

The task in local `do_it.md` requires identifying query/form/JSON/cookie/header/path
inputs without losing repeated names. The original headers/parameters maps cannot
represent that information. This is an intentional additive contract change for that
requirement, with Python, Java, documentation and the OpenAPI snapshot updated together.

Both request and response accept optional `header_entries`, an ordered list of
`{"name": "Cookie", "value": "q=monkey"}` objects. Missing/null falls back to the old
`headers` map. A present list, including `[]`, is authoritative; never merge the two.
New Burp extraction sends both formats; older backends ignore the additional field.
Older extensions continue to work but cannot recover already lost duplicate headers.

Keep `parameters` as its original optional map for compatibility. Reconstruct inputs
from URL, raw body and headers on the backend. Use flat-map entries only for names not
reconstructed, with location `unknown`, never guess query versus body. Duplicate
parameters in query/form/JSON/cookies are preserved in the internal normalized list.

Endpoint, response envelope, Finding/Evidence schemas and Analyzer signature stay
unchanged. No job ID or feature object is added to the response. Reflection evidence
and coverage warnings use the existing Finding contract, so no UI redesign is needed.

The contract remains frozen at this revised snapshot. Future changes still require
an explicit rationale and coordinated producer/consumer tests.
