# Session cookie deserialized into the user object

Source: PyFu, unsafe Python deserialization
Original URL: https://pyfu.io/python-based-web-application-attacks/authentication-and-authorization-attacks/authentication-bypass-via-unsafe-python-deserialization/
Raw file: raw/other/authentication-bypass-via-unsafe-python-deserialization.md

The saved page is a paraphrase.

## Rule

The server stores the session by serializing a user object into the cookie, then deserializes that cookie on the next request and reads the identity from the object. The client holds the bytes the server will trust as the user id and the role.

## Same shape

Any authentication check that rebuilds the current user from bytes the client sends back, whether those bytes are a language-native serialization, an unsigned blob, or a decoded object. The check accepts the identity inside the bytes. It does not compare a password on that request.
