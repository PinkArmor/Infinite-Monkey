---
logic_id: LOGIC-FLOW-002
category: authentication_workflow
source_url: https://portswigger.net/web-security/authentication
---

A multi-step check can treat success from one gate as if the next gate had also passed. The response then contains a completion token, a session cookie, or a redirect into an authenticated area, while this request's body does not contain the field the next step should have checked. The hypothesis is that a step was skipped. The normal success response for comparison is not in this transaction.
