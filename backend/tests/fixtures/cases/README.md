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
- `dataset` defaults to `regression`. A real `lab_capture` requires a PortSwigger
  HTTPS `reference`, actual `captured_at` with timezone, `collected_by`, and a
  `description`. Metadata is a collector assertion; it does not prove independence.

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
4. Run `python -m pytest tests/test_case_fixtures.py -q` and
   `python -m app.evaluation -v` from `backend/`.

## Import raw HTTP messages

Save the selected request and response as separate UTF-8 text files. Both need
their start line, headers, a blank line and the decoded body. Preserve duplicate
headers. Compressed/chunked wire messages must first be decoded; the importer
rejects them instead of treating encoded bytes as evidence.

From `backend/`, use `python -m app.evaluation.import_capture --help`. Example:

```bash
../.venv/bin/python -m app.evaluation.import_capture \
  --request ../plan/captures/request.txt \
  --response ../plan/captures/response.txt \
  --url 'https://YOUR-LAB-HOST/filter?category=Gifts%27' \
  --id SQLI-L001 --family sql_injection --label vulnerable \
  --expected 'SQL Injection (error-based indicator)' \
  --reference '<HTTPS URL of the PortSwigger lab description>' \
  --description 'Describe the submitted input and visible DB error' \
  --dataset lab_capture --captured-at '2026-11-11T20:00:00+07:00' \
  --collected-by 'Dang Duc Tai' \
  --replacements ../plan/captures/private-replacements.json \
  --out ../plan/tai-cases/sql_injection/SQLI-L001.json
```

Replace the example URL, timestamp and description with the actual capture.
`--url` is the real destination, even when the request Host header was poisoned;
its path/query must match the saved request. The importer does not replay traffic,
execute an analyzer or choose labels. For benign cases omit `--expected`.

The optional replacements file is a JSON map of real strings to dummy strings.
Replacements are simultaneous and consistent in the URL, request and response;
use the same private map for related sequence captures. Manually review secrets
and PII afterward. The importer cannot infer every sensitive field. Keep original
traffic and the replacement map outside Git. Existing output is never overwritten.

Import single-pair evidence only. Sequence-level ground truth (MFA completion,
low/high sessions, token reuse) belongs in a separately labelled sequence and
must not be inferred as confirmed from one response.
