---
logic_id: LOGIC-ENUM-001
category: username_enumeration
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/03-Identity_Management/04-Account_Enumeration_and_Guessable_User_Account/
---

A credential check reveals whether an account identifier exists when the response text differs between two failures: a username that does not exist, and a username that exists with a wrong password. The two messages might be "unknown user" and "incorrect password", or two JSON bodies that are not the same string. Both responses can still use status 401. The difference in the response body is the signal. One identical generic sentence for both failures does not support this mechanism.
