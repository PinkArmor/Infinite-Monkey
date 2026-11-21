# Reference equality used as value equality

Source: Java Language Specification, section 15.21.3
Original URL: https://docs.oracle.com/javase/specs/jls/se21/html/jls-15.html#jls-15.21.3
Raw file: raw/other/java/java_regex.md

The raw file is the expressions chapter, not a regular-expression article. The authentication rule in it is reference equality.

## Rule

For two references, `==` is true only when both are null or both point at the same object. Two distinct `String` objects compare false under `==` even when they contain the same characters. `s.equals(t)` compares the characters.

## Same shape

Any authentication decision that uses `==` on a role, a username, a token, or a password object. The same characters in a new `String` fail the check. A check written with `equals` accepts those same characters.
