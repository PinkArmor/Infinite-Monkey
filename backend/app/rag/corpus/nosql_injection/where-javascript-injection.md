---
family: nosql_injection
title: Syntax injection into $where and server-side JavaScript
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://www.mongodb.com/docs/manual/reference/operator/query/where/
  - https://www.mongodb.com/docs/manual/core/server-side-javascript/
  - https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection
weaknesses:
  - NoSQL JavaScript injection payload accepted (unverified)
  - NoSQL Injection (error-based indicator)
  - Injection confirmed by a time delay
---

## Mechanism

The $where operator takes a JavaScript expression or function and evaluates it for every
document, with the document available as this. An application that builds that
expression by concatenation, for example this.category == 'fizzy', lets input break out
of the string and add its own JavaScript. PortSwigger calls this syntax injection: it
resembles SQL injection, but the injected language is JavaScript. mapReduce,
$accumulator and $function also run server-side JavaScript. The injected code can change
the condition, read other fields of the document through this, or burn time with sleep.
Fix: do not build $where strings from input; use ordinary operators or $expr, and
disable server-side JavaScript with --noscripting or security.javascriptEnabled: false
when it is not needed.

## Trigger conditions

A value reaches a JavaScript string inside a query. A single quote then produces a
syntax failure: HTTP 500 or an error mentioning SyntaxError, JSInterpreterFailure or
"unterminated string literal", and a second quote does not repair it, unlike SQL. Fuzz
strings such as '"`{ ;$Foo} $Foo \xYZ, or the single characters ' " \ ; { }, show which
characters are processed. In captured traffic the input carries '||'1'=='1, ' && 0 &&
'x, this.password or a sleep call (kinds js-boolean, js-logic, js-this-property,
js-call). An accepted payload alone is NoSQL JavaScript injection payload accepted
(unverified); with a database error it is NoSQL Injection (error-based indicator).

## Confirmation

Use a true and a false JavaScript condition that keep the string balanced: ' && 1 && 'x
must return the baseline page and ' && 0 && 'x a different one. The pair shows that the
injected expression is evaluated, without relying on any error text. '||'1'=='1 is the
always-true override that returns every document; use it with care, because the same
value in an update or delete would touch every document. A null byte after the quote, as
in fizzy'%00, can make MongoDB ignore the rest of the condition and is confirmed by
extra results. For timing, {"$where": "sleep(5000)"} delays the response by five
seconds; measure the baseline several times first.
