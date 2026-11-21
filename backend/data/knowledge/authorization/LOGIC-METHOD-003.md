---
logic_id: LOGIC-METHOD-003
category: method_override
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
---

Some front controllers honor X-Original-URL or X-Rewrite-URL and route the backend to a path that the front authorization check did not see. This applies only when the request actually carries one of those headers. The backend path must receive the same ownership check as the path that was authorized.
