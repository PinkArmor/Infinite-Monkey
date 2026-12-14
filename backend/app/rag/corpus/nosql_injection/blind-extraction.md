---
family: nosql_injection
title: Blind data extraction and unknown field names
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/NoSQL%20Injection/README.md
  - https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection
  - https://www.mongodb.com/docs/manual/reference/operator/query/where/
weaknesses:
  - NoSQL Injection (boolean-based differential)
  - Injection confirmed by conditional responses
---

## Mechanism

When an injected condition changes the response but no data is printed, values are read
one character at a time. With syntax injection the condition is JavaScript on the
current document: admin' && this.password[0] == 'a' || 'a'=='b is true only when the
first character is a, and this.password.match(/\d/) tests for a digit. With operator
injection the same question is asked with $regex: {"$regex":"^a.*"} matches when the
value starts with a. MongoDB collections have no fixed schema, so field names may have
to be discovered first, by testing this.fieldname != '' against a field known to exist
and one known not to, or by reading the keys of the document.

## Trigger conditions

A boolean channel already exists: a true condition and a false condition give two
distinguishable responses, for example user details against "Could not find user", or
"Account locked" against "Invalid username or password". In captured traffic the input
carries this.<field>, .match(, a $regex with a growing prefix, or a "$where" key added
next to the normal fields. The active probe reports the underlying channel as NoSQL
Injection (boolean-based differential) and the sequence analysis as Injection confirmed
by conditional responses. Many near-identical requests that differ in one character are
the signature of an extraction in progress.

## Confirmation

Confirm the channel before extracting. For an added operator, send "$where":"0" and then
"$where":"1" next to the normal fields: different responses show that the JavaScript is
evaluated. Find the length first, with this.password.length == N or {"$regex":"^.{N}$"},
then each character. Field names are read without a dictionary through
"$where":"Object.keys(this)[0].match('^.{0}a.*')", moving the index and the offset. A
timing variant uses a conditional sleep. As a control, a known-true and a known-false
question must give the two expected responses before and after the run. In a report, the
proof of the channel is enough; do not extract real secrets.
