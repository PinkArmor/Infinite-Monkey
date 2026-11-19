---
title: "The Empty JSON Object That Made a Private Profile Public"
tags:
  - dotnet
  - aspnet
  - nullable
published: "2026-11-05"
synthetic: true
used_for: LOGIC-DEFAULT-001
source_url: synthetic://authentication/raw/other/dotnet/nullable-default-fail-open
---

# The Empty JSON Object That Made a Private Profile Public

> Synthetic local research write-up. The product and incident are fictional.

The profile endpoint started with a private profile. Public visibility was a sensitive
state transition and required the current password:

```json
{
  "isPublic": true,
  "current_password": "password123"
}
```

Without the password, the endpoint returned `401`.

An empty JSON object was supposed to fail validation:

```json
{}
```

Instead, the response returned:

```json
{"status":"success","isPublic":true}
```

The nullable boolean became `null`, the password guard only ran for the explicit
`true` branch, and the final assignment defaulted the missing value to public:

```csharp
profile.IsPublic = requested ?? true;
```

Three separate concepts had collapsed into one operation:

- whether the field was present,
- whether the requested transition passed authorization,
- which value should be stored when the field was absent.

Presence must be checked before authorization and defaulting. If the field is required,
return a validation error instead of choosing a security-sensitive fallback.
