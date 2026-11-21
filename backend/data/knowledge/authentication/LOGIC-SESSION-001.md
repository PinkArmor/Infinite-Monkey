---
logic_id: LOGIC-SESSION-001
category: session_validation
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/06-Session_Management/03-Session_Fixation/
---

Session fixation keeps a session id that the client supplied. The request already sends that id, often in a cookie, before the credential check. After the check succeeds, the server marks that same id as authenticated instead of issuing a new one. The response Set-Cookie repeats the incoming value, or the response sends no new id. The signal is adoption of a client-supplied session identifier.
