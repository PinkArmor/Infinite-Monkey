---
logic_id: LOGIC-FLOW-001
category: authentication_workflow
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/04-Authentication/04-Bypassing_Authentication_Schema/
---

A workflow can return status 200, a Set-Cookie session, or a bearer token while the request never included the password, code, or token that this step is supposed to verify. The check did not read a value, yet the response has the success shape used after a passed check. The signal is that success together with the absent field. What a later action would allow is not shown here.
