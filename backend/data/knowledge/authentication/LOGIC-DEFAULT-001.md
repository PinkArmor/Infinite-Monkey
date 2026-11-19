---
logic_id: LOGIC-DEFAULT-001
category: nullable_default_fail_open
source_url: synthetic://authentication/raw/other/dotnet/nullable-default-fail-open
---

A missing nullable boolean may be converted to null and then replaced by a security-sensitive default. The request object may have no fields while the response fields contain isPublic: boolean true. When the authorization check runs only for an explicit true value, the empty request skips the password check and the fallback enables the public state with status 200. Presence, authorization, and defaulting must be separate decisions, and a required field must not silently choose a permissive fallback.
