---
logic_id: LOGIC-ENUM-002
category: username_enumeration
source_url: https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-different-responses
---

The same split can appear as a different status code or a different set of response fields. One failure returns a body that only names the username. The other returns a body that only names the password. Status codes such as 200, 401, and 404 can differ between those two failures even when the sentences look similar. A single response supports only a hypothesis until the other shape has been observed.
