---
title: 'From P4 to P1 — Day 7: IDOR and Broken Object-Level Authorization (BOLA) in Bug Bounty Hunting'
subtitle: 'Series: From P4 to P1: The Bug Hunter’s Journey

  Day: 07/30

  Topic: IDOR, BOLA, Access Control Testing, and Manual Validation'
tags:
- Cybersecurity
- Ethical Hacking
- Web Applications
- Application Security
- Bug Bounty
published: '2026-10-30'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@cyb3rD1vvya/from-p4-to-p1-day-7-idor-and-broken-object-level-authorization-bola-in-bug-bounty-hunting-753591f3405a
source_url: https://medium.com/@cyb3rD1vvya/from-p4-to-p1-day-7-idor-and-broken-object-level-authorization-bola-in-bug-bounty-hunting-753591f3405a
---

# From P4 to P1 — Day 7: IDOR and Broken Object-Level Authorization (BOLA) in Bug Bounty Hunting

*Series: From P4 to P1: The Bug Hunter’s Journey
Day: 07/30
Topic: IDOR, BOLA, Access Control Testing, and Manual Validation*

*Published Oct 30, 2026 · Free: Yes*

### Introduction

Imagine logging into a web application and opening your profile.

You notice that the application retrieves your information using an API request like this:

```vbnet
GET /api/users/1024/profile HTTP/1.1
Host: example.com
Authorization: Bearer YOUR_SESSION_TOKEN
```

Now, imagine changing the user ID from `1024` to `1025` and receiving another user's private information.

You haven't bypassed authentication. You haven't guessed a password. You simply changed an object identifier.

This is a classic example of **Insecure Direct Object Reference (IDOR)**.

In API security, this type of weakness is closely associated with **Broken Object-Level Authorization (BOLA)**.

For bug bounty hunters, IDOR is particularly important because it can expose personal information, private documents, financial records, and other sensitive resources.

Today, we'll explore how IDOR works, where to look for it, how to validate it safely, and how to write a professional vulnerability report.

### 1. What is IDOR?

IDOR occurs when an application uses a user-controlled identifier to access an object without properly verifying whether the requesting user is authorized to access that object.

An object could be:

- A user profile
- An invoice
- An order
- A document
- A support ticket
- A payment record
- A project
- An API resource

Consider this example:

```sql
GET /api/invoices/5001 HTTP/1.1
Authorization: Bearer USER_A_TOKEN
```

The application returns invoice `5001`.

If the same user can change the identifier to `5002` and retrieve an invoice belonging to another user without authorization, an IDOR vulnerability may exist.

The fundamental problem is not the predictable identifier.

**The real problem is the absence of proper server-side authorization checks.**

### 2. IDOR vs. BOLA: What's the difference?

These terms are closely related, but their usage differs.

**IDOR (Insecure Direct Object Reference):**

Traditionally describes a situation where an application exposes a direct object reference and fails to enforce authorization when that reference is manipulated.

**BOLA (Broken Object-Level Authorization):**

An API security weakness in which an application fails to verify whether the authenticated user is allowed to access or modify a particular object.

BOLA is addressed in the OWASP API Security Top 10.

For example:

ScenarioSecurity issueUser A accesses User B's profileUnauthorized data accessUser A downloads User B's invoiceUnauthorized document accessUser A modifies User B's orderUnauthorized data modificationUser A deletes another user's projectUnauthorized object deletion

A useful distinction: authentication establishes who the user is, while authorization determines what that user is allowed to do.

An application can authenticate users correctly and still contain serious IDOR vulnerabilities.

### 3. Where should bug hunters look for IDOR?

During authorized testing, pay attention to endpoints that accept identifiers representing individual resources.

### A. User-related endpoints

Examples:

```bash
GET /api/users/1024
GET /api/profile/1024
GET /api/accounts/1024/details
```

Check whether the application correctly restricts access to the authenticated user's own information.

### B. Document and file endpoints

Examples:

```bash
GET /api/documents/5001
GET /api/files/7002/download
GET /api/reports/3005
```

Documents and files are particularly interesting because they may contain confidential information.

### C. Order and invoice endpoints

Examples:

```bash
GET /api/orders/2001
GET /api/invoices/5001
GET /api/payments/8001
```

Review whether users can access only the transactions they are authorized to view.

### D. Support ticket endpoints

Examples:

```bash
GET /api/tickets/1001
GET /api/conversations/2002
```

Support systems may contain personal information, internal discussions, and attachments.

### E. Update and delete endpoints

Don't restrict your investigation to GET requests.

Also review authorized application workflows involving:

```bash
PUT /api/profile/1024
PATCH /api/orders/2001
DELETE /api/documents/5001
```

An authorization weakness can affect reading, modifying, or deleting resources.

Always use test-owned objects and avoid destructive testing against real users' resources.

### 4. How to test IDOR manually

The most important part of IDOR testing is comparing access between two identities.

Use two test accounts that you control and that are permitted by the bug bounty program.

### Step 1: Create two test accounts

For this example:

- Account A: Researcher-controlled account
- Account B: Second researcher-controlled account

Create a test resource under each account, such as a profile or document.

Record the resource identifiers.

### Step 2: Capture a legitimate request

Log in using Account A and access its own resource.

For example:

```vbnet
GET /api/documents/1001 HTTP/1.1
Host: example.com
Authorization: Bearer ACCOUNT_A_TOKEN
```

Record the response and confirm that Account A owns document `1001`.

### Step 3: Compare authorization behavior

Now, while remaining authenticated as Account A, request the test document belonging to Account B.

For example:

```vbnet
GET /api/documents/1002 HTTP/1.1
Host: example.com
Authorization: Bearer ACCOUNT_A_TOKEN
```

Here, document `1002` belongs to Account B.

Observe how the application responds.

Possible outcomes include:

- `200 OK` with Account B's document: Potential authorization weakness.
- `403 Forbidden`: Access denied.
- `404 Not Found`: Resource may be hidden or unavailable.
- `401 Unauthorized`: Authentication is missing or invalid.

A status code alone does not prove whether authorization is correctly implemented. Inspect the actual response and verify resource ownership.

### Step 4: Verify the result

If Account A can access Account B's test resource, verify that:

1. Account B owns the resource.
2. Account A is not authorized to access it.
3. The application returns the actual resource rather than a generic response.
4. The behavior is reproducible.

Do not use another researcher's account, access real customers' private records, or collect unnecessary personal information.

### Step 5: Test other operations carefully

Where the program permits it, assess whether the same authorization weakness affects update or delete operations.

Use disposable test resources owned by your accounts.

Never modify or delete another person's actual data to prove a vulnerability.

### 5. Common IDOR testing mistakes

### Mistake 1: Assuming sequential IDs mean IDOR

Predictable identifiers are not automatically vulnerabilities.

An application can use sequential IDs safely if it enforces authorization on the server.

### Mistake 2: Testing with only one account

Without a second identity or a known ownership boundary, it can be difficult to establish whether access is unauthorized.

Use two accounts you control whenever possible.

### Mistake 3: Trusting HTTP status codes alone

A `200 OK` response does not necessarily mean sensitive information was disclosed.

Inspect the response body and verify the ownership of the resource.

### Mistake 4: Ignoring authorization in non-GET requests

IDOR can affect read, update, and delete operations.

Review the full resource lifecycle where authorized.

### Mistake 5: Reporting missing authorization without proving ownership

A strong report demonstrates that one account accessed a resource belonging to another account without permission.

### Mistake 6: Overstating the impact

Do not claim account takeover or complete database exposure when you have only demonstrated access to one object.

Severity should reflect the actual impact and scope.

### 6. How to write a professional IDOR vulnerability report

Here is a sample report based on the two-account testing scenario.

**Title:** IDOR Allows One User to Access Another User's Private Document

**Severity:** High (subject to demonstrated impact and program severity criteria)

**Description:**

During the security assessment, an authorization weakness was identified in the document retrieval endpoint.

The application failed to properly verify whether the authenticated user had permission to access the requested document.

By requesting a document identifier belonging to a second test account while authenticated as the first test account, the application returned the document successfully.

This indicates a failure in server-side object-level authorization.

**Steps to Reproduce:**

1. Create two test accounts within the authorized application.
2. Log in using Account B and create a test document.
3. Record the document identifier.
4. Log in using Account A.
5. Capture a legitimate request to retrieve Account A's own document.
6. Replace the document identifier with the identifier of Account B's test document.
7. Send the modified request using Account A's authentication credentials.
8. Observe whether the application returns Account B's document.

**Expected Result:**

The application should verify resource ownership or the user's assigned permissions before returning the requested document.

Unauthorized access should be rejected.

**Actual Result:**

The application returns the document belonging to Account B while the request is authenticated as Account A.

**Impact:**

An attacker with a valid account may be able to access documents belonging to other users, potentially exposing confidential information.

The impact depends on the sensitivity of the affected documents and the number of resources accessible through the authorization weakness.

**Remediation:**

- Enforce server-side object-level authorization on every resource request.
- Verify resource ownership or assigned permissions before returning data.
- Apply authorization checks consistently across GET, POST, PUT, PATCH, and DELETE operations.
- Avoid relying on client-side validation or unpredictable identifiers as security controls.
- Implement centralized authorization middleware where appropriate.
- Add automated tests covering cross-user resource access.

**OWASP Mapping:**

- OWASP API Security Top 10: API1:2023 — Broken Object Level Authorization.
- CWE-639: Authorization Bypass Through User-Controlled Key.
- CWE-862: Missing Authorization.

### 7. How to prevent IDOR vulnerabilities

From a developer's perspective, the most effective protection is proper server-side authorization.

For example, instead of retrieving a document solely by its identifier:

```javascript
const document = await Document.findById(documentId);
```

The application should also enforce the user's authorization:

```javascript
const document = await Document.findOne({
    _id: documentId,
    ownerId: authenticatedUser.id
});
```

This is a simplified illustration. Real applications may need role-based permissions, shared-resource access, organizational boundaries, or other authorization rules.

Additional recommendations:

- Implement deny-by-default authorization
- Validate permissions for every requested object.
- Enforce tenant isolation in multi-tenant applications.
- Test authorization across different user roles.
- Log and monitor suspicious access attempts.
- Include cross-account authorization tests in CI/CD pipelines.

Remember that UUIDs and random identifiers can make enumeration harder, but they do not replace authorization checks.

### 8. Day 7 IDOR testing checklist

Before submitting an IDOR finding, verify:

- The endpoint is within the authorized scope.
- Two test accounts are available.
- Resource ownership has been established.
- The request is authenticated as the correct test account.
- The resource identifier has been changed.
- Unauthorized access is confirmed through response content.
- The test does not expose real users' private information.
- The impact is accurately documented.
- The report includes reproducible steps and remediation.

### Final Thoughts

IDOR is a great example of why authentication alone is not enough to secure an application.

A user may successfully log in, receive a valid session, and still access information they should never be allowed to see.

As bug hunters, we need to look beyond the endpoint and identifier. We need to understand who owns the resource, who is requesting it, and whether the application correctly enforces that relationship.

**Remember: Changing an ID is easy. Demonstrating a broken authorization boundary is what makes an IDOR report valuable.**

This is Day 7 of _From P4 to P1: The Bug Hunter's Journey_.

We're moving from configuration-level findings toward vulnerabilities that can directly affect user privacy and application integrity.

**Coming tomorrow — Day 8: Broken Function-Level Authorization (BFLA). What happens when a normal user can access administrative functionality?**

Follow along for the next part of the series.