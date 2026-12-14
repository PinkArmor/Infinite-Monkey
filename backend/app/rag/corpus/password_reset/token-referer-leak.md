---
family: password_reset
title: Reset token leaked through the Referer header
sources:
  - https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities
  - https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
weaknesses:
  - Password reset token may leak via Referer
---

## Mechanism

A reset token usually arrives in the URL of the reset page. When that page loads
resources from other hosts, such as analytics scripts, fonts or images, the browser may
send the full page URL, token included, in the Referer header of those requests. Whoever
operates or observes the third-party host receives a working token. Modern browsers
default to strict-origin-when-cross-origin, which removes the path and query for
cross-site requests, but a page or server that sets unsafe-url or
no-referrer-when-downgrade, and older browsers, send the whole URL. Fix: set
Referrer-Policy: no-referrer on reset pages and avoid third-party resources there.

## Trigger conditions

The request opens the reset page with the token in the query string. The response body
references a script, image, frame or stylesheet on another host, and the Referrer-Policy
response header is missing or permissive. The analyzer reports Password reset token may
leak via Referer, at low confidence when the policy is simply absent and higher when it
is explicitly unsafe-url or no-referrer-when-downgrade. An ordinary link that the user
may or may not click is weaker than a resource the browser fetches on its own, and
same-host resources leak nothing.

## Confirmation

Trigger a reset and open the link with the browser's network panel or a proxy recording.
Find the requests to other hosts and read their Referer header. The full reset URL with
the token confirms the leak; only the origin, or no header at all, means the browser's
policy protected it. Check the Referrer-Policy header and any meta referrer tag of the
page, and repeat once the token has been used to see whether it is still valid when it
leaks.
