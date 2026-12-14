---
family: nosql_injection
title: Authentication bypass through a JSON login body
sources:
  - https://portswigger.net/web-security/nosql-injection
  - https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/NoSQL%20Injection/README.md
  - https://wstg.owasp.org/latest/11-Injection/02-NoSQL_Injection
  - https://cwe.mitre.org/data/definitions/943.html
weaknesses:
  - NoSQL Injection (possible authentication bypass)
---

## Mechanism

A login that looks the user up with the parsed request values, for example
find({username: body.username, password: body.password}), compares whatever the client
sends. If both fields are replaced by operators, the condition matches accounts without
knowing a password: {"username":{"$ne":"invalid"},"password":{"$ne":"invalid"}} matches
every credential pair whose values are not "invalid" and logs in as the first user of
the collection. A specific account is targeted with a literal or $in for the username
and an operator for the password, or with $regex for a prefix. CWE-943 covers this as
improper neutralisation of special elements in data query logic. Fix: require strings
for both fields and compare a password hash in code, not in the query.

## Trigger conditions

The login endpoint accepts JSON, or a form whose bracket parameters become objects. The
request holds an operator in the username or password field, and the response carries
the signs of a successful login: a redirect away from the login page, a new session
cookie, or a logged-in body, with no failure message. The analyzer reports this
combination as NoSQL Injection (possible authentication bypass). A different failure
message is a sign as well: "Account locked" in place of "Invalid username or password"
shows that the operator matched an account. A response that still says the credentials
are invalid means the operator did not match, not that it was ignored.

## Confirmation

Three requests settle it: the same username with a wrong literal password must fail; the
password replaced by {"$ne": "<unused value>"} must succeed or reach a different account
state; and {"$eq": "<unused value>"} must fail like the wrong literal. Test the username
field the same way. To log in as a chosen user, use
{"username":{"$in":["admin","administrator","superadmin"]},"password":{"$ne":""}}.
Record which account was entered and log out. When the application answers the operator
with an error for every variant, operators are being rejected and nothing is confirmed.
