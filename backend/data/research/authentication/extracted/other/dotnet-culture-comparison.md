# Culture-sensitive case folding used as an identifier check

Source: Microsoft, Best practices for comparing strings in .NET
Original URL: https://learn.microsoft.com/en-us/dotnet/standard/base-types/best-practices-strings
Raw file: raw/other/dotnet/c_sharp_compare_string.md

## Rule

In the Turkish culture `tr-TR`, the capital of "i" (U+0069) is "İ" (U+0130), and the lowercase letter without a dot "ı" (U+0131) capitalizes to "I". `String.ToUpper()` and `String.ToLower()` follow the current culture. `StringComparison.OrdinalIgnoreCase` does not.

A culture-sensitive uppercasing of a name that contains "i" therefore does not produce the ASCII uppercase an identifier list expects.

## Same shape

Any authentication check that case-folds a username, a role, or a denylist entry with `ToUpper()` or `ToLower()` and then compares the result. Ordinal comparison treats the same pair of strings as equal across cultures.
