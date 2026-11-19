---
logic_id: LOGIC-SESSION-003
category: session_validation
source_url: https://adebayosec.medium.com/auth-bypass-a-story-of-linkedins-sneaky-session-update-bypass-2c9ee712b48c
---

A session-update endpoint may accept account identity or authorization attributes from the client and apply them to the current session. When the server does not bind those attributes to the authenticated principal or require re-authentication, a successful update can change the identity or privileges used by later requests. The visible signal is successful session mutation together with client-supplied identity fields; later access with the updated session confirms the impact.
