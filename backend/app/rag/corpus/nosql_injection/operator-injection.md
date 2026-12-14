---
family: nosql_injection
title: Query operator injection ($ne, $gt, $regex, $in, $exists)
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection
  - https://www.mongodb.com/docs/manual/reference/operator/query/
  - https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/NoSQL%20Injection/README.md
weaknesses:
  - NoSQL operator accepted (unverified)
  - Possible NoSQL Injection (server error after operator payload)
---

## Mechanism

MongoDB queries are objects, and keys that start with a dollar sign are operators: $ne
matches every value that is not equal to the given one, $gt values greater than it, $in
any value of a list, $nin none of a list, $exists documents that have the field, and
$regex values that match a pattern. If the application passes a parsed request value
straight into the query, an attacker can replace a string with an object and change the
meaning of the condition: {"username":"wiener"} becomes {"username":{"$ne":"invalid"}}
and now matches every other user. Fix: check the type of every value, reject objects and
arrays where a string or number is expected, and reject or strip keys that start with $.

## Trigger conditions

The endpoint accepts a JSON body and uses its values in a filter, or the framework turns
bracket notation into nested objects: PHP, and Express with the extended query parser,
read username[$ne]=invalid as the same object. In the request an operator appears as a
nested JSON key or inside brackets in a parameter name (kinds json-operator and
bracket-operator). The response is accepted instead of rejected and usually differs from
the one for a plain wrong value. Alone, an accepted operator is reported as NoSQL
operator accepted (unverified); when the server fails with 5xx, as Possible NoSQL
Injection (server error after operator payload). Query-builder APIs that document
operators in filters[...] parameters are expected behaviour, not injection.

## Confirmation

Compare the operator with a literal. Send $ne of a value that cannot occur and $eq of
the same value. If operators are evaluated, $ne matches what the literal did not and $eq
matches nothing, so the two responses differ and one of them equals the response to the
original request. An application that treats both as plain values, or rejects both,
answers them alike. Test each field on its own first, then both. If a form does not
accept brackets, change the method to POST, set Content-Type to application/json and
send the same fields as JSON. A length probe such as password[$regex]=.{3} narrows a
value further.
