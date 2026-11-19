# Authentication cookie flags and stamp invalidation

Source: OWASP DotNet Security Cheat Sheet
Original URL: https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html
Raw file: raw/owasp/DotNet_Security_Cheat_Sheet.md

## Rule

An authentication cookie is marked `HttpOnly` and `Secure`. `SameSite` is chosen for the flow that must send the cookie.

`SlidingExpiration` renews the ticket on activity. It is not an absolute end of the session.

A security-sensitive change updates the user's security stamp. On the next stamp check, cookies issued under the old stamp are rejected. Rejection waits for `ValidationInterval`. It is not immediate.

## Same shape

Any authentication cookie, not only an ASP.NET Identity cookie. Missing flags are visible on `Set-Cookie`. A password change, logout, or other identity change that leaves the old ticket acceptable is the same invalidation gap, whatever the ticket is called.
