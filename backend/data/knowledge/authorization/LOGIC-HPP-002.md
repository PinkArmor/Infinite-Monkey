---
logic_id: LOGIC-HPP-002
category: http_parameter_pollution
source_url: https://portswigger.net/web-security/access-control
---

The same object reference may be supplied in the query string and again in the body. One parser checks the query value and another parser stores or loads the body value. The two values can name different objects. The authorization decision and the lookup must read the same source.
