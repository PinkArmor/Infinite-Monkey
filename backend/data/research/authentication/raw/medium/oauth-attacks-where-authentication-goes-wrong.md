---
title: 'OAuth Attacks: Where Authentication Goes Wrong'
subtitle: 'You have probably seen a button like:'
tags:
- Cybersecurity
- Oauth
- AI
- Bug Bounty
- Information Security
published: '2026-09-06'
free: false
freedium_url: https://freedium-mirror.cfd/https://medium.com/@paritoshblogs/oauth-attacks-where-authentication-goes-wrong-d16f8fca28ec
source_url: https://medium.com/@paritoshblogs/oauth-attacks-where-authentication-goes-wrong-d16f8fca28ec
---

# OAuth Attacks: Where Authentication Goes Wrong

*You have probably seen a button like:*

*Published Sep 06, 2026 · Free: No*

**"Continue with Google"**
**"Sign in with GitHub"**
**"Login with Microsoft"**

You click it, choose your account, approve a few permissions, and suddenly you are logged in.

It feels simple.

Behind that simple button, however, there is a complicated chain of redirects, authorization requests, codes, tokens, validation checks, and trust relationships.

And when even one part of that chain is implemented incorrectly, the result can be serious.

An attacker may be able to trick a user into authorizing the wrong client, steal an authorization code, abuse a leaked token, or cause an application to associate the attacker's account with the victim's session.

This is why OAuth security is not simply about choosing a popular identity provider.

It is about correctly implementing the entire flow.

### First: What Exactly Is OAuth?

Before discussing attacks, we need to understand what OAuth actually does.

OAuth 2.0 is an **authorization framework**.

Its primary purpose is to allow an application to obtain limited access to a protected resource without requiring the user to give that application their password.

The original OAuth specification describes roles including the resource owner, client, authorization server, and resource server.

A simplified example looks like this:

**You → Application → Google → Application → API**

Imagine a photo-editing application that wants to access some of your photos stored with another service.

Instead of giving the photo-editing application your password, you authorize it through the service's authorization server.

The application receives a credential, such as an access token, that represents the permissions you granted.

The application can then use that token to access permitted resources.

Your password never needs to be given to the third-party application.

That separation is one of OAuth's biggest advantages.

### OAuth Is Not the Same Thing as Authentication

This is one of the most common misunderstandings.

**OAuth is primarily about authorization.**

It answers:

> _"What is this application allowed to access?"_

Authentication answers a different question:

> _"Who is this user?"_

For standardized authentication on top of OAuth 2.0, we commonly use **OpenID Connect (OIDC)**.

OpenID Connect describes itself as an identity layer built on top of OAuth 2.0. It provides a way for a client to verify the identity of an end user and receive identity information, including through an ID Token.

So think of it this way:

TechnologyMain purposeOAuth 2.0AuthorizationOpenID ConnectAuthentication/identityAccess TokenAccess to a resource/APIID TokenInformation about the authenticated userRefresh TokenObtain new access tokens

This distinction becomes extremely important when analyzing OAuth vulnerabilities.

### The Main Players

Let's simplify the terminology.

### 1. Resource Owner

Usually, this is the user.

You.

You own the data or resources that an application wants to access.

### 2. Client

This is the application requesting access.

For example:

- a web application
- a mobile application
- a desktop application

### 3. Authorization Server

This server handles authorization.

It authenticates the user, asks for consent when required, and issues authorization artifacts such as authorization codes and tokens.

### 4. Resource Server

This is the API or service holding the protected resources.

It receives access tokens and decides whether a request is authorized.

### A Normal OAuth Authorization Code Flow

Let's take a simplified example.

You visit:

**example-app.com**

You click:

**Continue with Google**

The application redirects your browser to Google's authorization endpoint.

Conceptually, the request may contain information such as:

```ini
client_id=12345
redirect_uri=https://example-app.com/oauth/callback
response_type=code
scope=openid profile email
state=random-value
code_challenge=random-challenge
code_challenge_method=S256
```

The authorization server authenticates you.

You approve the requested permissions.

The authorization server then redirects your browser back to the application's registered callback:

```bash
https://example-app.com/oauth/callback?code=AUTHORIZATION_CODE
```

The application receives the authorization code.

It then communicates with the token endpoint and exchanges the code for tokens.

Conceptually:

```css
Authorization Code
        ↓
     Token Endpoint
        ↓
Access Token + ID Token
```

The application can then use the appropriate token for the appropriate purpose.

This flow is much safer than simply handing tokens around in the browser.

The OAuth security best current practice recommends protecting authorization-code flows with mechanisms such as PKCE, with PKCE required for public clients and recommended more broadly.

### So Where Does OAuth Go Wrong?

OAuth itself is not automatically insecure.

The real problem is usually **implementation**.

The protocol gives developers security mechanisms.

Developers have to use them correctly.

Let's look at the most important failure points.
### 1. Weak Redirect URI Validation

One of the most important parts of an OAuth flow is the:

**redirect_uri**

This tells the authorization server where the browser should be sent after authorization.

Suppose the legitimate application has:

```bash
https://example.com/oauth/callback
```

The authorization server should not casually accept:

```bash
https://example.com.attacker.com/callback
```

or some other attacker-controlled destination.

If redirect URI validation is too flexible, authorization codes or tokens can potentially be sent somewhere they were never supposed to go.

This is why modern OAuth security guidance recommends **exact string matching** for registered redirect URIs, with a specific localhost exception for native applications.

### The lesson

Don't treat redirect URIs as ordinary user input.

They are part of the security boundary.

### 2. The Missing `state` Parameter

Another important defense is:

**state**

The basic idea is simple.

When the application starts an OAuth transaction, it generates a random value.

For example:

```ini
state = random-session-specific-value
```

It sends that value during authorization.

When the authorization server redirects the browser back, the application receives the state value.

The application checks:

> _"Is this the same OAuth transaction that I started?"_

If the value doesn't match, the application should reject the response.

Without proper transaction binding, an attacker may be able to manipulate the authorization flow and cause the application to process an authorization response that wasn't legitimately initiated by the victim.

This is closely related to CSRF-style attacks and authorization-response injection.

The current OAuth security guidance emphasizes transaction-specific values and strong binding between the authorization transaction, client, and user agent.

### 3. Authorization Code Injection

The authorization code is supposed to represent a particular authorization transaction.

If an application blindly accepts a code without ensuring that the code belongs to the transaction it started, an attacker may try to introduce a different authorization code into the victim's flow.

Imagine this conceptually:

```rust
Victim starts login
        ↓
Application expects:
Victim's authorization code
        ↓
Attacker introduces:
Attacker's authorization code
        ↓
Application processes it
        ↓
Unexpected account association
```

The exact consequences depend on the application architecture, but this class of mistake can lead to serious account-binding problems.

PKCE provides an important defense.

### 4. PKCE: The Extra Lock on the Authorization Code

PKCE stands for:

**Proof Key for Code Exchange**

It was originally designed to protect authorization code flows for public clients, especially mobile applications, but current best practice recommends it more broadly.

The idea is surprisingly elegant.

Before starting the authorization request, the client creates a secret value:

```typescript
code_verifier
```

It derives a challenge from it:

```ini
code_challenge = SHA256(code_verifier)
```

The authorization request contains the challenge.

Later, when exchanging the authorization code, the client provides the original verifier.

Conceptually:

```sql
Client
Generate:
code_verifier
        ↓
Create:
code_challenge
        ↓
Authorization Request
        ↓
Authorization Server
        ↓
Authorization Code
        ↓
Token Request + code_verifier
        ↓
Authorization Server verifies
```

An attacker who somehow obtains the authorization code doesn't automatically possess the verifier.

That makes the stolen code much less useful.

### 5. Why PKCE Matters

Consider a situation where an attacker manages to obtain an authorization code.

Without an additional binding mechanism, the attacker may attempt to redeem that code.

With PKCE:

```java
Authorization Code
        +
Correct code_verifier
        =
Successful exchange
```

Without the correct verifier:

```java
Authorization Code
        +
Wrong/Missing verifier
        =
Rejected
```

This is why RFC 9700 requires public clients to use PKCE and recommends it for confidential clients as well.

### 6. Confusing Access Tokens With ID Tokens

This is another major developer mistake.

An **access token** is intended to provide access to protected resources.

An **ID Token** is part of OpenID Connect and communicates authentication information about the user.

They are not interchangeable.

A developer might think:

> _"I received a JWT. It contains the user's email. I'll just trust it."_

That's dangerous reasoning.

The application must understand:

- Who issued the token?
- Who is the token intended for?
- Has the signature been correctly verified?
- Has the token expired?
- Is this actually an ID Token?
- Is the token intended for this application?
- Does the authentication transaction match?

Security isn't achieved merely because the token happens to be formatted as a JWT.

### 7. Failing to Validate the ID Token Correctly

OpenID Connect defines validation requirements for ID Tokens.

Important claims include things such as:

```lua
iss
sub
aud
exp
iat
nonce
```

For example:

### `iss`

Issuer.

It identifies the authority that issued the token.

### `sub`

Subject.

It identifies the user within that issuer's namespace.

### `aud`

Audience.

It identifies the intended recipient of the token.

### `exp`

Expiration.

It limits how long the token remains valid.

### `nonce`

A value used to associate the authentication response with the original authentication request.

OpenID Connect requires clients to validate ID Tokens, and the current OAuth security guidance also emphasizes validating the appropriate authentication and transaction bindings.

The important lesson is:

**Never treat "valid-looking JWT" as equivalent to "trusted identity."**

### 8. Token Leakage

Tokens are credentials.

That sounds obvious, but developers sometimes forget it.

An access token should be treated like a sensitive secret.

A token can accidentally appear in:

- application logs
- browser history
- URLs
- analytics systems
- error reports
- screenshots
- debugging output
- client-side storage
- monitoring platforms

If a bearer access token is stolen, an attacker may be able to use it as the legitimate holder.

This is why modern OAuth guidance discusses token replay prevention and recommends sender-constrained access tokens where appropriate, including mechanisms such as DPoP or mutual TLS.

### 9. Why Putting Sensitive Tokens in URLs Is Dangerous

URLs are not always private.

They can end up in:

```bash
Browser history
Logs
Analytics
Proxy systems
Monitoring tools
Referrer-related contexts
```

Imagine a sensitive credential appearing in:

```bash
https://example.com/callback?access_token=SECRET
```

That credential has now become part of the URL.

The fewer places a secret appears, the better.

Modern OAuth guidance specifically addresses leakage risks around redirect-based flows and recommends designs that reduce token exposure in URLs.

### 10. Open Redirectors

An open redirector is an endpoint that accepts a destination from user-controlled input and redirects the browser there.

Conceptually:

```bash
example.com/redirect?url=somewhere
```

If the application allows arbitrary destinations, an attacker may abuse that trusted domain as part of a larger attack chain.

OAuth makes this especially interesting because redirects are fundamental to many authorization flows.

The current OAuth security best practice explicitly recommends that clients and authorization servers avoid open redirectors.

### 11. Authorization Server Mix-Up Attacks

Modern OAuth deployments can involve multiple authorization servers.

For example, an application might support:

- Google
- Microsoft
- GitHub
- enterprise identity providers
- multiple internal identity providers

Now imagine the client expects authorization from:

```css
Provider A
```

but somehow processes a response associated with:

```css
Provider B
```

If the application does not properly identify and bind the authorization server to the transaction, the security assumptions can break.

This is known as a **mix-up attack**.

Modern OAuth guidance discusses explicit issuer identification and other mechanisms to protect against this class of problem.

### 12. The `nonce` Matters in OpenID Connect

If you're using OpenID Connect, you will encounter another important value:

**nonce**

The application creates a random nonce and associates it with the authentication request.

The resulting ID Token should contain the expected nonce.

The application then verifies it.

Conceptually:

```makefile
Authentication Request
        ↓
    nonce = X
        ↓
    ID Token
        ↓
    nonce = X
        ↓
    Accepted
```

If the expected value isn't present or doesn't match, the application should reject the authentication result.

The important principle is the same as before:

**Bind the response to the transaction that created it.**

### 13. Client Secrets Are Not Always Secret

OAuth distinguishes between different client types.

A server-side application may be able to protect credentials.

A mobile application or browser-based application generally cannot assume that a value embedded in distributed client software remains secret.

Anyone who receives the application can potentially inspect it.

This means developers shouldn't treat a value embedded in frontend JavaScript or a mobile application as a long-term confidential secret.

The security model needs to match the type of client.

RFC 6749 distinguishes confidential and public clients based on their ability to maintain credential confidentiality.

### 14. The Browser Changes Everything

OAuth flows in browser-based applications have their own security considerations.

The browser is a powerful environment, but it is also exposed to:

- malicious scripts
- browser extensions
- XSS
- third-party content
- redirects
- cross-origin behavior
- storage risks
- leaked URLs

In August 2026, the IETF published **RFC 10017**, specifically covering threats, consequences, and best practices for browser-based applications using OAuth 2.0.

This is important because OAuth security isn't just a protocol problem.

It is also an **application architecture problem**.

### A Simple Attack Story

Let's imagine a fictional application:

**PhotoBox**

PhotoBox lets users sign in with an external identity provider.

A normal flow looks like:

```sql
User
  ↓
PhotoBox
  ↓
Identity Provider
  ↓
User authenticates
  ↓
Authorization Code
  ↓
PhotoBox callback
  ↓
Token exchange
  ↓
Authenticated session
```

Now imagine PhotoBox has several implementation mistakes:

- weak redirect URI validation
- no proper transaction binding
- no PKCE
- poor token validation

The problem isn't one magical "OAuth exploit."

The problem is that several security boundaries have been weakened.

An attacker may then look for ways to manipulate the authorization response, redirect sensitive information, inject authorization artifacts, or abuse tokens.

This is an important lesson:

**OAuth attacks are often chains of small mistakes rather than one spectacular bug.**

### What Developers Should Do Instead

A secure OAuth implementation should start with the current standards rather than old tutorials or random code snippets.

Here is a practical checklist.

### 1. Prefer Authorization Code Flow

For modern applications, authorization code based designs are generally the foundation.

Avoid blindly copying old OAuth examples from outdated tutorials.

The original OAuth specification has since been updated by newer security guidance.

### 2. Use PKCE

Especially for public clients.

And current best practice recommends PKCE more broadly because it provides strong protection against authorization-code misuse and injection.

### 3. Validate `state`

Make it:

- unpredictable
- transaction-specific
- correctly bound to the user's session/browser

Never treat it as a decorative parameter.

### 4. Validate Redirect URIs Strictly

Use exact registered redirect URIs.

Don't implement dangerous wildcard matching just because it is convenient.

The current OAuth security BCP explicitly recommends exact string matching for registered redirect URIs, subject to the defined localhost exception.

### 5. Validate ID Tokens Properly

Don't just decode the JWT.

Verify:

- signature
- issuer
- audience
- expiration
- nonce where applicable
- other protocol-required claims

### 6. Protect Tokens

Don't casually log them.

Don't expose them unnecessarily.

Don't place sensitive credentials into URLs when the architecture can avoid it.

Use appropriate token lifetime and storage strategies.

### 7. Use TLS Everywhere

OAuth involves credentials, authorization codes, and tokens.

Transport security isn't optional.

Modern OAuth security guidance recommends end-to-end TLS between relevant components.

### 8. Follow Provider Documentation

Google, Microsoft, GitHub, Auth0, Okta and other providers may have provider-specific requirements.

Don't assume that an OAuth implementation that works with one provider automatically has the same security properties everywhere.

### OAuth Security Checklist

Before deploying an OAuth/OIDC integration, ask:

```css
[ ] Are we using Authorization Code Flow?
[ ] Are we using PKCE?
[ ] Is state unpredictable and transaction-specific?
[ ] Are redirect URIs strictly validated?
[ ] Are authorization responses bound to the correct transaction?
[ ] Are ID Tokens properly validated?
[ ] Are issuer and audience checked?
[ ] Is nonce validated where required?
[ ] Are access tokens protected from leakage?
[ ] Are tokens excluded from unnecessary logs?
[ ] Are open redirectors prevented?
[ ] Are OAuth endpoints protected with TLS?
[ ] Are public and confidential clients modeled correctly?
[ ] Are refresh tokens protected?
[ ] Are token privileges appropriately limited?
[ ] Are we following current OAuth security guidance?
```

If several answers are "no," the OAuth implementation deserves a security review.

### The Bigger Lesson

OAuth can look complicated because there are so many moving parts.

But most of the security principles come back to a few simple ideas.

### Know who is talking to whom.

Don't blindly trust an authorization response.

### Bind every transaction.

Use mechanisms such as `state`, PKCE, and `nonce` appropriately.

### Validate everything that establishes trust.

A token is not trustworthy merely because it has a JWT structure.

### Minimize the value of stolen credentials.

Short lifetimes, appropriate scopes, and token replay protections can reduce impact.

### Don't trust old tutorials.

OAuth security has evolved.

The IETF's 2025 OAuth Security BCP explicitly updates earlier OAuth security guidance and deprecates some older, less secure approaches.

### Final Thoughts

The biggest misconception about OAuth is that the presence of a large identity provider automatically makes an application secure.

It doesn't.

A user can authenticate with one of the world's biggest identity providers, and the application can still have a serious OAuth vulnerability.

The identity provider can do its job correctly.

The cryptography can be correct.

The tokens can be correctly signed.

And the application can still be vulnerable because it handled a redirect incorrectly, failed to validate a transaction, accepted an unexpected authorization response, or trusted the wrong token.

That is what makes OAuth security interesting.

**The weakest part of the authentication chain can determine the security of the entire application.**

So the next time you click **"Sign in with Google"**, remember that the button is only the visible part.

Behind it is a security protocol where redirects, authorization codes, tokens, identities, and trust relationships all have to line up correctly.

And when they don't, authentication can go wrong in ways that are much more subtle than simply stealing a password.

### References

For anyone implementing OAuth/OIDC, these are worth reading directly:

- **RFC 6749 — The OAuth 2.0 Authorization Framework**
- **RFC 9700 — Best Current Practice for OAuth 2.0 Security**
- **OpenID Connect Core 1.0**
- **RFC 10017 — OAuth 2.0 for Browser-Based Applications**

The most important one for a modern security review is **RFC 9700**, which was published by the IETF in January 2025 as the current OAuth 2.0 security Best Current Practice.