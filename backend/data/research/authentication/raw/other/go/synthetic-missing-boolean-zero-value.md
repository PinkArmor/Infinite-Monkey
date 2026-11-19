---
title: "When Missing Means False: A Go Zero-Value Authentication Bypass"
tags:
  - golang
  - authentication
  - zero-value
published: "2026-11-05"
synthetic: true
used_for: LOGIC-ZERO-001
source_url: synthetic://authentication/raw/other/go/missing-boolean-zero-value
---

# When Missing Means False: A Go Zero-Value Authentication Bypass

> Synthetic local research write-up. The product and incident are fictional.

The email-change endpoint required a password when the request explicitly enabled
re-authentication:

```json
{
  "new_email": "next@lab.test",
  "require_reauth": true,
  "current_password": "password123"
}
```

An enabled flag with the wrong password returned `401`.

Removing the flag entirely changed the outcome:

```json
{"new_email": "bypass@lab.test"}
```

The email changed and the response returned `200`.

The request struct used a plain boolean:

```go
RequireReauth bool `json:"require_reauth"`
```

In Go, an omitted boolean receives its zero value, `false`. The guard therefore saw
the same value as an explicit opt-out:

```go
if body.RequireReauth && body.CurrentPassword != storedPassword {
    deny()
}
```

The parser erased the distinction between “the client said false” and “the client did
not send the field.” A pointer or a separate presence flag preserves that distinction
and lets the handler fail closed.
