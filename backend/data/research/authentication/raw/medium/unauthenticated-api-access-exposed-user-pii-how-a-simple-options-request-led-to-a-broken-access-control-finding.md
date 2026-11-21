---
title: 'Unauthenticated API Access Exposed User PII: How a Simple OPTIONS Request Led to a Broken Access Control Finding'
subtitle: 'Sometimes while testing an application, you find interesting things simply because you stop and ask:'
tags:
- Bug Bounty
- Cybersecurity
- Vulnerability
- Security
- Api Security
published: '2026-09-28'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@gkushagra333/unauthenticated-api-access-exposed-user-pii-how-a-simple-options-request-led-to-a-broken-access-b81d3bbb9d64
source_url: https://medium.com/@gkushagra333/unauthenticated-api-access-exposed-user-pii-how-a-simple-options-request-led-to-a-broken-access-b81d3bbb9d64
---

# Unauthenticated API Access Exposed User PII: How a Simple OPTIONS Request Led to a Broken Access Control Finding

*Sometimes while testing an application, you find interesting things simply because you stop and ask:*

*Published Sep 28, 2026 · Free: Yes*

> **_"Why is the browser sending this request?"_**

That happened to me while testing a web application in an authorized environment.

I started with something very simple: a login page.

I opened Burp Suite, captured the login flow, and began looking at the requests.

One request immediately caught my attention:

<picture>
  <source media="(max-width: 768px)" srcset="/img/medium/700/1*-ib6B1s7LS8QtJ2WYbVBww.png 1x">
  <source media="(min-width: 769px)" srcset="/img/medium/2000/1*-ib6B1s7LS8QtJ2WYbVBww.png 1x">
  <img src="/img/medium/700/1*-ib6B1s7LS8QtJ2WYbVBww.png" alt="None" width="1850" height="450" loading="lazy" data-zoom-src="/img/medium/4000/1*-ib6B1s7LS8QtJ2WYbVBww.png" class="prose-image"/>
</picture>

```makefile
OPTIONS /api/users/auth/login/ HTTP/1.1
Host: api.example.com
Accept: */*
Access-Control-Request-Method: POST
Access-Control-Request-Headers: content-type
Origin: https://fd.example.com
```

At first, I didn't fully understand why the browser was sending an `OPTIONS` request before the actual login request.

So I started investigating.

And that eventually led me to a completely different API endpoint and an interesting access-control issue.

### First: What is this OPTIONS request?

If you're new to web security, seeing:

```bash
OPTIONS /api/users/auth/login/
```

can be confusing.

I initially thought:

> _"Is OPTIONS actually part of the login?"_

Not exactly.

In this case, it was related to **CORS preflight**.

The frontend and API were hosted on different origins:

```makefile
Frontend:
https://frontend.example.com
API:
https://api.example.com
```

Because the browser considers these different origins, it may need to perform a CORS preflight before sending the actual request.

The browser sends something like:

```bash
OPTIONS /api/users/auth/login/
Origin: https://frontend.example.com
Access-Control-Request-Method: POST
Access-Control-Request-Headers: content-type
```

In simple language, the browser is asking the API:

> _"I am coming from this origin. I want to send a POST request with this header. Are you allowing me to do that?"_

The server can respond with CORS headers such as:

```yaml
Access-Control-Allow-Origin: https://frontend.example.com
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: POST
```

If the browser is satisfied with the response, it can proceed with the actual request.

### Then I started looking around

This is where the testing became interesting.

Instead of focusing only on the login request, I started looking at the API structure. After understanding the application logic flow i think let's give a try via manipulating the path:-

So I tried:

```vbnet
GET /api/users/ HTTP/1.1
Host: api.example.com
```

And the server responded:

```bash
HTTP/1.1 200 OK
Content-Type: application/json
```

<picture>
  <source media="(max-width: 768px)" srcset="/img/medium/700/1*g_B1jcaIVtYwKAk54aXqtw.png 1x">
  <source media="(min-width: 769px)" srcset="/img/medium/2000/1*g_B1jcaIVtYwKAk54aXqtw.png 1x">
  <img src="/img/medium/700/1*g_B1jcaIVtYwKAk54aXqtw.png" alt="None" width="1724" height="777" loading="lazy" data-zoom-src="/img/medium/4000/1*g_B1jcaIVtYwKAk54aXqtw.png" class="prose-image"/>
</picture>

The response contained a paginated list of users.

For example, it returned fields such as:

```perl
{
    "userid": 00,
    "username": "example_user",
    "email": "user@example.com",
    "full_name": "Example User",
    "department": "HR",
    "date_joined": "...",

}
```

### The important test: Am I authenticated?

I tested the endpoint while **logged out of the platform**.

No authenticated session.

No login.

No user credentials.

Then I requested:

```bash
GET /api/users/
```

And the server still returned the user data.

That changed the nature of the finding.

This wasn't simply:

> _"I discovered an API endpoint."_

It became:

> **_"An unauthenticated requester can access an API function containing user information."_**

These are two completely different API resources.

### Login endpoint

```bash
/api/users/auth/login/
```

### User-list endpoint

```bash
/api/users/
```

The first request was related to CORS preflight.

The second request accessed a user-list API.

The actual security issue was that **the user-list function did not appear to enforce the authentication/authorization boundary that should have protected the data**.

That distinction is important.

### And what about the PII?

The response wasn't just:

```json
{
  "id": 99
}
```

It included information such as:

```sql
Username
Email
Full name
Department
Registration date
Last login information
```

Depending on the application's intended privacy model, these fields can constitute personal or sensitive information.

OWASP identifies unauthorized exposure of sensitive information as a consequence/category associated with access-control failures, including CWE-200.

But in this particular case, the **first and strongest problem** is not necessarily that the API returned too many fields.

The bigger problem is:

> **_An unauthenticated user could access the endpoint at all._**

### One thing I learned: Don't worship the status code

A `200 OK` isn't automatically a vulnerability.

A `401 Unauthorized` isn't automatically secure either.

The important question is:

> **_Does the server enforce the application's intended authorization policy?_**

For example:

```makefile
Expected:
Anonymous → 401
Normal user → limited data
Admin → full user list
```

If instead:

```sql
Anonymous → 200 + full user list
```

then there's an authorization problem.

Byeeeeeeee thank you much for reading hope you get some learning..