---
logic_id: LOGIC-PARSER-002
category: parser_content_type
source_url: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/04-Authentication/04-Bypassing_Authentication_Schema/
---

Some handlers validate the body only when Content-Type is application/json. A request can keep a JSON object in the body while setting Content-Type to application/x-www-form-urlencoded, or the reverse. The schema check tied to the header is skipped, and the next parser does not see the fields the schema would have required. Compare Content-Type with the raw body shape, and compare the status with an otherwise similar request whose header and body agree.
