---
logic_id: LOGIC-SESSION-002
category: session_validation
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/06-Session_Management/02-Cookies_Attributes/
---

A session cookie is weakly held when Set-Cookie omits Secure, HttpOnly, or SameSite. Secure limits the cookie to HTTPS. HttpOnly keeps script from reading the cookie. SameSite limits when the browser attaches it. The signal is which of those attribute names are missing. The cookie value itself is not part of the signal. These are review signals; the impact depends on the cookie role, transport, and other access-control mechanisms.
