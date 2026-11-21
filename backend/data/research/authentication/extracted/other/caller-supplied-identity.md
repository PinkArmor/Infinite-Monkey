# Caller-supplied value accepted as the authenticated identity

Source: PyFu, development-environment header
Original URL: https://pyfu.io/python-based-web-application-attacks/authentication-and-authorization-attacks/authentication-bypass-via-development-environment-headers-abuse/
Raw file: raw/other/authentication-bypass-via-development-environment-headers-abuse.md

The saved page is a paraphrase. The header names below are the ones in that paraphrase, not a captured production request.

## Rule

The route treats one request header as proof that authentication already happened. The password check does not run when that header has the expected value.

## Same shape

Any authentication check that returns success because a header, a form field, or an already-filled context has a value the caller can set. The field name can be a user id, a role, or a development flag. The shape is the same: the caller supplies the identity, and the check does not compare a secret.
