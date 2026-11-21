---
logic_id: LOGIC-ENUM-003
category: username_enumeration
source_url: https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-subtly-different-responses
---

Two failed authentication responses can differ subtly through response length, wording, status, timing, headers, or field shape even when both appear to use a generic error. A difference becomes meaningful only when repeated for a known-invalid account and a known-valid account. A single response is not enough to establish enumeration; compare at least two failure cases and control for request size and transport variation.
