---
family: nosql_injection
title: NoSQL database errors and what they prove
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection
  - https://www.mongodb.com/docs/manual/faq/fundamentals/
  - https://github.com/fiznool/express-mongo-sanitize
  - https://mongoosejs.com/docs/api/mongoose.html
weaknesses:
  - NoSQL database error disclosure
  - NoSQL Injection (error-based indicator)
---

## Mechanism

A database error in a response shows how far a value travelled. Special characters that
the query language gives meaning to, ' " \ ; { } and $ in MongoDB, cause an error only
if the value is concatenated into a query or script. When a driver builds the query as a
BSON object, MongoDB's documentation notes that such characters simply match no
document. An error without any injected input is an information disclosure, not an
injection. Defences that remove the cause are type checks and an allow-list of accepted
keys; libraries such as express-mongo-sanitize strip keys that begin with $ or contain a
dot, and Mongoose sanitizeFilter wraps nested $ objects in $eq so they are compared as
values.

## Trigger conditions

The response body contains driver or engine wording: MongoError or MongoServerError,
"unknown operator", CastError: Cast to ... failed, BSONError, JSInterpreterFailure, or
SyntaxError next to $where. If the request carried an operator, a JavaScript payload or
a syntax-breaking character, the analyzer reports NoSQL Injection (error-based
indicator). If the request was ordinary, it reports NoSQL database error disclosure with
CWE-209, because nothing shows that input reached the query. A validation message
written by the application, such as "Missing parameter", is not a database error and
means the query never ran.

## Confirmation

Show that the error depends on the input. The same request with an ordinary literal
value must succeed, and the special character must bring the error back. Then escape the
character: a bare quote that fails while \' does not suggests a string context that can
be broken. An unknown operator such as {"$foo": 1} that produces "unknown operator"
proves that keys of the request are interpreted as operators even when $ne is filtered.
An error alone never confirms data access; follow it with a true/false pair before
calling the finding confirmed.
