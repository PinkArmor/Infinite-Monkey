# Execution log: OS Command Injection in storeId (form) on POST /vulnerable/form

Report IM-CMDI-0D2C5F7B · Execution Log · Infinite Monkey

> Diagnostic record of what the tool did. It is not a vulnerability report.

## Run summary

| Field | Value |
|---|---|
| Job status | Active Completed |
| Verification | Confirmed |
| Backend analyzer mode | rule |
| Active run state | COMPLETED / COMPLETED |
| Request budget | 3 of 9 used |

## Recorded details

## Command Injection active test — confirmed_output

Report CMDI-0d2c5f7b

### Target and method

- Target: POST http://127.0.0.1:9003/vulnerable/form
- Tested input: FORM storeId#1 body.storeId
- Result: confirmed_output
- Confidence: 0.95
- Explanation: Both benign echo probes returned their random marker, which was absent from the baseline.
- Evidence summary: 2 of 2 output markers observed; 3 of 9 requests used.
- Limitation: loopback lab only

### Planner

- Source: rule
- Reason: storeId reaches a stock-check handler; shell-like names rank first.
- Recommended probes: posix_echo_semicolon, posix_echo_pipe

### Decision trace

- rule / OUTPUT_PROBE: Two independent markers were new versus baseline.
- policy / STOP: Output confirmed; timing pairs were not needed.

### Request and response evidence

#### Request #1 — baseline

- Probe: none
- Request: POST http://127.0.0.1:9003/vulnerable/form
- Mutated value: item42
- Status: 200; marker observed: false; new vs baseline: false; elapsed ms: 6

**Response excerpt** (as recorded in the execution log)

```text
42 units
```

#### Request #2 — probe

- Probe: posix_echo_semicolon
- Request: POST http://127.0.0.1:9003/vulnerable/form
- Mutated value: item42;echo im_7f3a
- Status: 200; marker observed: true; new vs baseline: true; elapsed ms: 15

**Response excerpt** (as recorded in the execution log)

```text
42 units
im_7f3a
```

#### Request #3 — verification

- Probe: posix_echo_pipe
- Request: POST http://127.0.0.1:9003/vulnerable/form
- Mutated value: item42|echo im_b21c
- Status: 200; marker observed: true; new vs baseline: true; elapsed ms: 6

**Response excerpt** (as recorded in the execution log)

```text
im_b21c
```

### Interpretation

Two independent output markers absent from baseline confirm output-based command evaluation. If output checks do not confirm the issue, three interleaved timing/control pairs are measured; a time-based result requires consistent paired deltas and bounded median absolute deviation.

> Cookies, authorization headers, tokens, password-like fields and e-mail local parts are masked as [redacted] in this export. The captured data itself is unchanged.
