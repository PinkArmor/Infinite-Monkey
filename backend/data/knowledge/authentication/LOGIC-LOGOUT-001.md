---
logic_id: LOGIC-LOGOUT-001
category: session_invalidation
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/06-Session_Management/06-Logout_Functionality/
---

A logout response can return status 200, or another success body, while the server-side session record stays valid. Set-Cookie may be absent, or it may fail to expire the session id. On this single transaction the visible part is that success response. Whether the old id is still accepted is missing until a later request presents it.
