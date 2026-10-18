# Test-case fixtures

One captured request/response pair per file, labelled with the findings the
family analyzer must return. Used by `tests/test_case_fixtures.py` (exact match)
and by `python -m app.evaluation` (TP/FP/FN, precision/recall, timing).

```text
cases/<family>/<ID>.json      # <family> = key in analyzers/registry.py
```

```json
{
  "id": "SQLI-001",
  "family": "sql_injection",
  "label": "vulnerable",
  "reference": "PortSwigger lab: <lab name>",
  "description": "What the tester did and what the response shows",
  "transaction": { "request": { ... }, "response": { ... } },
  "expected": ["SQL Injection (error-based indicator)"]
}
```

- `transaction` uses the frozen `/api/v1/analyze` request schema
  (see `docs/api_contract_v0.0.md`).
- `label` is `vulnerable` (at least one expected weakness) or `benign`
  (`expected: []`).
- `expected` lists exact `weakness` names produced by the analyzer (constants at
  the top of each analyzer module).
- `id` is unique across all families; the folder must match `family`.

## Labelling rules

Labels describe what the analyzer **should report from this one pair**, using the
weakness table and confidence levels in `docs/family_analyzers.md`.

1. `expected` lists every weakness whose trigger in that table is visible in the
   pair, including low-confidence candidates (e.g. a session cookie issued before
   the code step). Do not add weaknesses that need a second request to see.
2. A pair from a vulnerable lab is still `benign` when the pair itself shows no
   trigger (normal browsing, a rejected attempt, the patched behaviour).
3. Each vulnerable case needs a `reference` to the lab or guide it reproduces and
   a `description` of what the tester changed; each family keeps benign cases for
   the false positives it is most likely to produce (similar names or paths in
   unrelated features, documented API syntax, admin pages for admins).
4. Values are dummies: no real cookies, tokens or credentials. Keep only headers
   the analyzer reads plus `Host` and `Content-Type`.
5. Prefix ids by family (`MFA-`, `RESET-`, `NOSQLI-`, `VAC-`, `SQLI-`), then `V`
   for vulnerable or `B` for benign and a number. Do not reuse ids.
6. Cases written together with an analyzer are regression tests. Report accuracy
   only on cases captured independently from labs, and say which set was used.

## Capturing from a PortSwigger lab

1. Solve or reproduce the lab with Burp; open **Proxy → HTTP History**.
2. For each relevant step, copy the request and response into a new file,
   keeping only headers that matter. Replace real session cookies with dummy
   values; never commit credentials for accounts you do not own.
3. Also add **benign** cases from the same lab (normal browsing, failed login,
   correct use of the feature) so false positives are measured.
4. Run `python -m pytest backend/tests/test_case_fixtures.py -q` and
   `python -m app.evaluation -v` from `backend/`.
