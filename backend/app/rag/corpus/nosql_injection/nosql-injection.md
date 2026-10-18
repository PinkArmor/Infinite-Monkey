---
family: nosql_injection
title: NoSQL injection (MongoDB)
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection
  - https://cwe.mitre.org/data/definitions/943.html
---

## Operator injection

When an application passes parsed JSON or qs-style parameters straight into a
MongoDB query, a user can send an object instead of a string. In JSON:
{"username": "admin", "password": {"$ne": ""}}; in URL-encoded bodies:
username=admin&password[$ne]=x. Operators such as $ne, $gt, $in and $regex change
the query meaning, so a login check like find({username, password}) matches any
password. Evidence: an operator in user input followed by signs of a successful
login (session cookie, redirect to an account page, token in the body). Fix:
enforce the expected type for every field (reject objects where a string is
expected) and strip keys beginning with $ (express-mongo-sanitize, mongo-sanitize,
Mongoose strictQuery).

## Extracting data with $regex

With operator injection on a login, {"username": "admin", "password": {"$regex":
"^a"}} returns success only when the password starts with a, which lets an
attacker recover the value character by character. Responses that differ between
true and false regex patterns are the evidence; one capture shows only acceptance.

## JavaScript and syntax injection ($where)

Queries using $where or mapReduce evaluate JavaScript on the server. A string
concatenated into such a query can break out with a quote: category=Gifts' causes
a JavaScript syntax error, Gifts'||1||' makes the condition always true and lists
hidden products, and x' && this.password[0]=='a' || 'a'=='b leaks fields one
character at a time. A null byte after the quote can truncate the rest of the
query. Typical error text: "JSInterpreterFailure", "SyntaxError: unterminated
string literal", "MongoServerError: unknown operator". Fix: never build $where
expressions from input; disable server-side JavaScript.

## Distinguishing query-builder APIs

Some APIs document operator syntax on purpose, for example Strapi
filters[price][$gt]=10 or LoopBack where filters. Such operators are expected and
are not evidence of injection unless they reach fields the API did not intend or
produce database errors.

## Error disclosure

MongoDB or Mongoose errors in responses (CastError, MongoServerError, BSONError)
expose query structure and help attackers craft payloads (CWE-209). Return
generic errors and log details server-side.
