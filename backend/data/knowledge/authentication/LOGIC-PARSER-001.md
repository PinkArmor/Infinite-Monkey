---
logic_id: LOGIC-PARSER-001
category: parser_content_type
source_url: https://medium.com/@21bec131/how-i-bypassed-a-billion-dollar-fintechs-mfa-with-a-single-content-type-twist-64642a09144d
---

A component may select its body parser from the Content-Type header. When Content-Type is application/x-www-form-urlencoded, a form parser looks for named fields. If the body is empty, or the body is JSON while the header says the body is a form, the expected field is absent from the parser's result and may be observed as null by the application. An unsafe loose equality comparison (==) can treat that null as equal to an empty string or to false. This can reach a success state, such as status 200, only when the downstream check treats the missing submitted value as valid, for example because the stored comparison value is also empty. Strict equality prevents null from matching an empty string or false, but null === null still passes when both sides are missing. The required field and stored reference must be validated as present before comparison. The same chain can apply to any check that reads one field and compares it.
