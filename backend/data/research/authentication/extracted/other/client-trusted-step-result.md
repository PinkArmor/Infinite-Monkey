# Client-side result treated as the server decision

Sources:
- https://medium.com/@mohamedramadan.mh7/how-i-got-a-free-order-by-bypassing-login-my-first-real-world-bug-38798b79a9d7
- https://adebayosec.medium.com/auth-bypass-a-story-of-linkedins-sneaky-session-update-bypass-2c9ee712b48c

Raw files:
- raw/medium/how-i-got-a-free-order-by-bypassing-login-my-first-real-world-bug.md
- raw/medium/auth-bypass-a-story-of-linkedins-sneaky-session-update-bypass.md

Both saved pages say the requests were reconstructed from the article. They are not original captures.

## Rule

The browser, or a proxy in front of it, changes the result of an authentication step before the next action trusts that result. One write-up changes a login JSON field from an error to success. The other changes a challenge redirect from the paused path to the settings path after the account holder denied the step.

## Same shape

Any flow where a later action trusts a boolean, a status, or a redirect target that the client was able to edit. The server decision has to be stored where the client cannot rewrite it.
