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

## Capturing from a PortSwigger lab

1. Solve or reproduce the lab with Burp; open **Proxy → HTTP History**.
2. For each relevant step, copy the request and response into a new file,
   keeping only headers that matter. Replace real session cookies with dummy
   values; never commit credentials for accounts you do not own.
3. Also add **benign** cases from the same lab (normal browsing, failed login,
   correct use of the feature) so false positives are measured.
4. Run `python -m pytest backend/tests/test_case_fixtures.py -q` and
   `python -m app.evaluation -v` from `backend/`.
