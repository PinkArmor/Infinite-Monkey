---
title: "Remember Me, Said the Ruby Form Array"
tags:
  - ruby
  - forms
  - truthiness
published: "2026-11-05"
synthetic: true
used_for: LOGIC-COLLECTION-001
source_url: synthetic://authentication/raw/other/ruby/form-array-truthiness
---

# Remember Me, Said the Ruby Form Array

> Synthetic local research write-up. The product and incident are fictional.

The remember-me endpoint correctly handled scalar strings:

```http
remember_me=false
```

That choice created a normal session. `remember_me=true` created a persistent one.

Then the parameter shape changed:

```http
remember_me[]=false
```

The parser returned:

```ruby
["false"]
```

The scalar normalization branch was skipped. The fallback used Ruby truthiness:

```ruby
remember = value ? "persistent" : "normal"
```

Only `nil` and `false` are falsy in Ruby. A non-empty array is truthy even when its
only member is the string `"false"`, so the server created a persistent session.

The type confusion came from accepting a collection for a field whose contract was a
single scalar. Form decoders can turn bracket syntax into arrays; authorization code
must reject that shape before applying truthiness.
