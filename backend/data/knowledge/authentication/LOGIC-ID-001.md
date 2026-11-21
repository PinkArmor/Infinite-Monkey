---
logic_id: LOGIC-ID-001
category: authentication_workflow
source_url: https://pyfu.io/python-based-web-application-attacks/authentication-and-authorization-attacks/authentication-bypass-via-development-environment-headers-abuse/
---

An application may trust a caller-supplied identity header such as an internal user name or authenticated-user value without a signature, session binding, or trusted-proxy check. A protected request then uses that header to choose the current principal. The signal is an identity-bearing header in the request and protected data or actions authorized for that identity in the response. Caller-controlled headers must never establish identity unless a trusted gateway strips and replaces them.
