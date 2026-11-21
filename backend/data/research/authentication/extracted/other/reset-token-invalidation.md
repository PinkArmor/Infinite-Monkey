# Older reset token still accepted after a newer one

Source: Neel Chauhan, password reset token invalidation
Original URL: https://medium.com/@neel.chauhan09/password-reset-tokens-that-never-die-testing-invalidation-not-just-generation-7cb0aa5718be
Raw file: raw/medium/password-reset-tokens-that-never-die-testing-invalidation-not-just-generation.md

The saved page is a paraphrase. Its HTTP examples are reconstructed. CWE-640 and CWE-613 are the names it attaches to the pattern.

## Rule

A reset secret stops being proof of the account after it has been replaced or after one secret for that account has been used. Two checks follow. Issuing a second secret rejects the first. Using one secret rejects every other secret still outstanding for that account.

## Same shape

Any authentication secret that is issued more than once: a reset token, a one-time link, or a session id replaced at login. Success of the newest secret does not show that an older secret was rejected. That takes a later request that still presents the older secret.
