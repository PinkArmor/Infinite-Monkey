---
title: Simple IDOR — When an Unauthorized User Can See Someone Else's Tasks
subtitle: 📝Introduction
tags:
- IDOR
- Broken Access Control
- Bug Bounty
- Cybersecurity
published: '2025-09-28'
free: true
freedium_url: https://freedium-mirror.cfd/https://medium.com/@robisubagja158/simple-idor-ketika-pengguna-tidak-sah-bisa-melihat-tugas-orang-lain-6ef274c79934
source_url: https://medium.com/@robisubagja158/simple-idor-ketika-pengguna-tidak-sah-bisa-melihat-tugas-orang-lain-6ef274c79934
---

# Simple IDOR — When an Unauthorized User Can See Someone Else's Tasks

*📝Introduction*

*Published Sep 28, 2025 · Free: Yes*

### 📝 Introduction

While testing a task-management application through a **self-hosted bug bounty program**, an *IDOR (Insecure Direct Object Reference)* flaw was found. Normally, a user should only be able to view tasks assigned to them — but by changing the ID in the URL `/task/detail/{id}`, a regular user could view another user's task with no authorization at all.

### 🔎 Background — What Is IDOR?

IDOR is a form of *Broken Access Control* where an application exposes a direct reference to an object without verifying ownership. If the server only checks whether the ID exists, rather than whether the requester actually has the right to access it, anyone who can guess a valid ID can reach someone else's resource.

### 🛠️ Exploitation (PoC — non-destructive)

1. Log in as a regular employee account.
2. Open a task, for example:

```bash
/task/detail/2
```

3. Change the numeric ID in the URL, for example:

```bash
/task/detail/3
```

4. The system displays the task details of another user → **IDOR confirmed**.

### ⚠️ Impact

- Internal task data exposed (title, description, deadline, comments, attachments).
- Potential PII leakage and compliance concerns.
- Could be leveraged for social engineering or to uncover further vulnerabilities.
- Severity: **Medium → High**.

### ✅ Brief Recommendations

- Enforce **object-level authorization** on the server (check ownership/role).
- Return **403 Forbidden** when the user isn't entitled to the resource.
- Make sure every API endpoint applies the same check, and add logging to detect ID enumeration.

### 🧾 Conclusion

It looks simple — just change a number in the URL — but the root cause is the lack of access-control validation on the server. **Authorization validation on the backend** is what stops a single digit from becoming a door into someone else's data.
