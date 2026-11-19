---
title: "A Free Payment Caused by Jackson's Helpful Type Conversion"
tags:
  - java
  - jackson
  - authentication
published: "2026-11-05"
synthetic: true
used_for: LOGIC-COERCE-001
source_url: synthetic://authentication/raw/other/java/jackson-scalar-coercion
---

# A Free Payment Caused by Jackson's Helpful Type Conversion

> Synthetic local research write-up. The product and incident are fictional.

The payment service rejected zero-value transactions when the amount arrived as a
JSON number:

```json
{"amount":0}
```

The validator inspected the raw token and stopped the request with `400`.

Changing the type changed the path:

```json
{"amount":"0"}
```

The validator saw a string and skipped its numeric-zero rule. Jackson then converted
that string to an integer:

```java
int amount = MAPPER.convertValue(node, Integer.class);
```

The business layer received `0`, approved the payment, and returned:

```json
{"status":"success","amount":0,"payment_status":"approved"}
```

The bug was not that Jackson can coerce scalar values. The bug was that validation
ran before coercion while authorization and persistence ran after it.

A secure design binds the payload into the domain type once, validates that result,
and uses the same value for every later decision.
