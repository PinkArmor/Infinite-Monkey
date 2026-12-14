# XXE active check and local lab

The XXE check is part of Sơn's Injection assignment. Passive triage recognizes an
XML request body and offers XXE as a reviewable test; that hint is not a finding.
The extension requires a plan review before it sends active requests:

1. **Run Security Test... → XML External Entity (XXE) → Continue to Plan** marks
   XXE as selected; it does not send a request to the target.
2. **Create Active Plan** parses the captured XML body and lists candidate text,
   tail and attribute locations. Qwen recommends a text location when available;
   deterministic path ranking is used if the planner is unavailable. Attributes
   remain visible for review but cannot be selected for a probe.
3. Select a testable XML text location, click **Run XXE Check**, review the
   selected path in the confirmation dialog and confirm.

The backend then sends at most four requests to the captured target:

1. A fresh baseline using the captured request.
2. A benign internal-entity control.
3. An external-entity probe with a random callback token.
4. A second external-entity probe with an independent token.

The active check can be cancelled from the extension. Cancellation stops before
the next exchange and interrupts the callback wait. A target request already in
progress may finish or hit the five-second timeout; its evidence is kept and the
result is marked cancelled, never as a safety verdict.

Only two observed callback tokens produce a confirmed XXE result. One observed
token is an unconfirmed signal. No callback means the check could not confirm
XXE; it does not prove that the XML parser is safe. Evidence records the status,
elapsed time, internal marker and callback observation for each exchange without
copying response bodies or unrelated application data into the report.

The current implementation deliberately accepts HTTP(S) loopback targets only.
The callback listener also must be reachable on loopback from the target process.
No file reads, arbitrary URL fetches, shell commands, redirects, or timing probes
are used. Existing DTD/entity declarations are rejected rather than combined with
the controlled probe.

## Start the backend and lab in WSL

In one WSL terminal, start the backend on its default loopback callback address:

```bash
cd backend
../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another WSL terminal, start the local vulnerable/patched lab:

```bash
cd backend
../.venv/bin/python -m uvicorn labs.xxe:app --host 127.0.0.1 --port 9006
```

The vulnerable lab has a strict entity resolver allowlist: it will fetch only a
random callback path on the backend's configured loopback address. The patched
route rejects `DOCTYPE` and `ENTITY` declarations.

## Send a request from Burp

Capture this request through Proxy or Repeater, or send it to Infinite Monkey from
the request/response editor:

```http
POST /vulnerable/xml HTTP/1.1
Host: 127.0.0.1:9006
Content-Type: application/xml

<?xml version="1.0"?>
<message><text>hello</text></message>
```

Choose **Run Security Test... → XML External Entity (XXE) → Continue to Plan**.
Click **Create Active Plan**, select `/message[1]/text[1]/text()` in the XML
location list, then click **Run XXE Check** and confirm the selected input. Use
**Cancel Active** to stop a running check. If it finishes normally, the detail should report two observed callbacks and
`XXE — confirmed external entity resolution`. Exporting the report includes all
completed exchange statuses, elapsed times and callback results.

Repeat with `/patched/xml` using a fresh plan. It should return no callback evidence and the result
must remain “not confirmed”; that outcome is not a proof of safety outside this
controlled lab.

## WSL and Windows Burp notes

When Burp runs on Windows but the extension backend and lab run in WSL, keep the
backend and lab bound to WSL loopback as above. The extension sends the active
test from the backend process, so the target's `127.0.0.1` is resolved inside
WSL. If the backend uses another port, set the same
`XXE_CALLBACK_BASE_URL=http://127.0.0.1:<port>` for the backend process; the lab
uses the same variable to enforce its callback allowlist.
