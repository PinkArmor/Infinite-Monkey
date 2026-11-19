# class Regexp

Regular expressions ( _regexp_ s) are patterns which describe the contents of a string. They’re used for testing whether a string contains a given pattern, or extracting the portions that match. They are created with the `/` _pat_`/` and `%r{` _pat_`}` literals or the `Regexp.new` constructor.

A regexp is usually delimited with forward slashes (`/`). For example:

```
/hay/ =~ 'haystack'   #=> 0
/y/.match('haystack') #=> #<MatchData "y">
```

If a string contains the pattern it is said to _match_. A literal string matches itself.

Here ‘haystack’ does not contain the pattern ‘needle’, so it doesn’t match:

```
/needle/.match('haystack') #=> nil
```

Here ‘haystack’ contains the pattern ‘hay’, so it matches:

```
/hay/.match('haystack')    #=> #<MatchData "hay">
```

Specifically, `/st/` requires that the string contains the letter _s_ followed by the letter _t_, so it matches _haystack_, also.

Note that any [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) matching will raise a [`RuntimeError`](https://docs.ruby-lang.org/en/3.2/RuntimeError.html) if timeout is set and exceeded. See [“Timeout”](https://docs.ruby-lang.org/en/3.2/Regexp.html#label-Timeout) section in detail.

## Regexp Interpolation[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Regexp+Interpolation) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

A regexp may contain interpolated strings; trivially:

```
foo = 'bar'
/#{foo}/ # => /bar/
```

## `=~` and [`Regexp\#match`](https://docs.ruby-lang.org/en/3.2/Regexp.html\#method-i-match)[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-3D~+and+Regexp-23match) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Pattern matching may be achieved by using `=~` operator or [`Regexp#match`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-match) method.

### `=~` Operator[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-3D~+Operator) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

`=~` is Ruby’s basic pattern-matching operator. When one operand is a regular expression and the other is a string then the regular expression is used as a pattern to match against the string. (This operator is equivalently defined by [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) and [`String`](https://docs.ruby-lang.org/en/3.2/String.html) so the order of [`String`](https://docs.ruby-lang.org/en/3.2/String.html) and [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) do not matter. Other classes may have different implementations of `=~`.) If a match is found, the operator returns index of first match in string, otherwise it returns `nil`.

```
/hay/ =~ 'haystack'   #=> 0
'haystack' =~ /hay/   #=> 0
/a/   =~ 'haystack'   #=> 1
/u/   =~ 'haystack'   #=> nil
```

Using `=~` operator with a [`String`](https://docs.ruby-lang.org/en/3.2/String.html) and [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) the `$~` global variable is set after a successful match. `$~` holds a [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object. [`Regexp.last_match`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-last_match) is equivalent to `$~`.

### [`Regexp\#match`](https://docs.ruby-lang.org/en/3.2/Regexp.html\#method-i-match) [`Method`](https://docs.ruby-lang.org/en/3.2/Method.html)[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Regexp-23match+Method) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The [`match`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-match) method returns a [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object:

```
/st/.match('haystack')   #=> #<MatchData "st">
```

## Metacharacters and Escapes[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Metacharacters+and+Escapes) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The following are _metacharacters_`(`, `)`, `[`, `]`, `{`, `}`, `.`, `?`, `+`, `*`. They have a specific meaning when appearing in a pattern. To match them literally they must be backslash-escaped. To match a backslash literally, backslash-escape it: `\\`.

```
/1 \+ 2 = 3\?/.match('Does 1 + 2 = 3?') #=> #<MatchData "1 + 2 = 3?">
/a\\\\b/.match('a\\\\b')                    #=> #<MatchData "a\\b">
```

Patterns behave like double-quoted strings and can contain the same backslash escapes (the meaning of `\s` is different, however, see [below](https://docs.ruby-lang.org/en/3.2/Regexp.html#label-Character+Classes)).

```
/\s\u{6771 4eac 90fd}/.match("Go to 東京都")
    #=> #<MatchData " 東京都">
```

Arbitrary Ruby expressions can be embedded into patterns with the `#{...}` construct.

```
place = "東京都"
/#{place}/.match("Go to 東京都")
    #=> #<MatchData "東京都">
```

## Character Classes[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Character+Classes) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

A _character class_ is delimited with square brackets (`[`, `]`) and lists characters that may appear at that point in the match. `/[ab]/` means _a_ or _b_, as opposed to `/ab/` which means _a_ followed by _b_.

```
/W[aeiou]rd/.match("Word") #=> #<MatchData "Word">
```

Within a character class the hyphen (`-`) is a metacharacter denoting an inclusive range of characters. `[abcd]` is equivalent to `[a-d]`. A range can be followed by another range, so `[abcdwxyz]` is equivalent to `[a-dw-z]`. The order in which ranges or individual characters appear inside a character class is irrelevant.

```
/[0-9a-f]/.match('9f') #=> #<MatchData "9">
/[9f]/.match('9f')     #=> #<MatchData "9">
```

If the first character of a character class is a caret (`^`) the class is inverted: it matches any character _except_ those named.

```
/[^a-eg-z]/.match('f') #=> #<MatchData "f">
```

A character class may contain another character class. By itself this isn’t useful because `[a-z[0-9]]` describes the same set as `[a-z0-9]`. However, character classes also support the `&&` operator which performs set intersection on its arguments. The two can be combined as follows:

```
/[a-w&&[^c-g]z]/ # ([a-w] AND ([^c-g] OR z))
```

This is equivalent to:

```
/[abh-w]/
```

The following metacharacters also behave like character classes:

- `/./` \- Any character except a newline.

- `/./m` \- Any character (the `m` modifier enables multiline mode)

- `/\w/` \- A word character (`[a-zA-Z0-9_]`)

- `/\W/` \- A non-word character (`[^a-zA-Z0-9_]`). Please take a look at [Bug #4044](https://bugs.ruby-lang.org/issues/4044) if using `/\W/` with the `/i` modifier.

- `/\d/` \- A digit character (`[0-9]`)

- `/\D/` \- A non-digit character (`[^0-9]`)

- `/\h/` \- A hexdigit character (`[0-9a-fA-F]`)

- `/\H/` \- A non-hexdigit character (`[^0-9a-fA-F]`)

- `/\s/` \- A whitespace character: `/[ \t\r\n\f\v]/`

- `/\S/` \- A non-whitespace character: `/[^ \t\r\n\f\v]/`

- `/\R/` \- A linebreak: `\n`, `\v`, `\f`, `\r``\u0085` (NEXT LINE), `\u2028` (LINE SEPARATOR), `\u2029` (PARAGRAPH SEPARATOR) or `\r\n`.


POSIX _bracket expressions_ are also similar to character classes. They provide a portable alternative to the above, with the added benefit that they encompass non-ASCII characters. For instance, `/\d/` matches only the ASCII decimal digits (0-9); whereas `/[[:digit:]]/` matches any character in the Unicode _Nd_ category.

- `/[[:alnum:]]/` \- Alphabetic and numeric character

- `/[[:alpha:]]/` \- Alphabetic character

- `/[[:blank:]]/` \- Space or tab

- `/[[:cntrl:]]/` \- Control character

- `/[[:digit:]]/` \- Digit

- `/[[:graph:]]/` \- Non-blank character (excludes spaces, control characters, and similar)

- `/[[:lower:]]/` \- Lowercase alphabetical character

- `/[[:print:]]/` \- Like \[:graph:\], but includes the space character

- `/[[:punct:]]/` \- Punctuation character

- `/[[:space:]]/` \- Whitespace character (`[:blank:]`, newline, carriage return, etc.)

- `/[[:upper:]]/` \- Uppercase alphabetical

- `/[[:xdigit:]]/` \- Digit allowed in a hexadecimal number (i.e., 0-9a-fA-F)


Ruby also supports the following non-POSIX character classes:

- `/[[:word:]]/` \- A character in one of the following Unicode general categories _Letter_, _Mark_, _Number_, _Connector\_Punctuation_

- `/[[:ascii:]]/` \- A character in the ASCII character set


  ```
  # U+06F2 is "EXTENDED ARABIC-INDIC DIGIT TWO"
  /[[:digit:]]/.match("\u06F2")    #=> #<MatchData "\u{06F2}">
  /[[:upper:]][[:lower:]]/.match("Hello") #=> #<MatchData "He">
  /[[:xdigit:]][[:xdigit:]]/.match("A6")  #=> #<MatchData "A6">
  ```


## Repetition[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Repetition) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The constructs described so far match a single character. They can be followed by a repetition metacharacter to specify how many times they need to occur. Such metacharacters are called _quantifiers_.

- `*` \- Zero or more times

- `+` \- One or more times

- `?` \- Zero or one times (optional)

- `{` _n_`}` \- Exactly _n_ times

- `{` _n_`,}` \- _n_ or more times

- `{,` _m_`}` \- _m_ or less times

- `{` _n_`,` _m_`}` \- At least _n_ and at most _m_ times


At least one uppercase character (‘H’), at least one lowercase character (‘e’), two ‘l’ characters, then one ‘o’:

```
"Hello".match(/[[:upper:]]+[[:lower:]]+l{2}o/) #=> #<MatchData "Hello">
```

### Greedy Match[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Greedy+Match) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Repetition is _greedy_ by default: as many occurrences as possible are matched while still allowing the overall match to succeed. By contrast, _lazy_ matching makes the minimal amount of matches necessary for overall success. Most greedy metacharacters can be made lazy by following them with `?`. For the `{n}` pattern, because it specifies an exact number of characters to match and not a variable number of characters, the `?` metacharacter instead makes the repeated pattern optional.

Both patterns below match the string. The first uses a greedy quantifier so ‘.+’ matches ‘<a><b>’; the second uses a lazy quantifier so ‘.+?’ matches ‘<a>’:

```
/<.+>/.match("<a><b>")  #=> #<MatchData "<a><b>">
/<.+?>/.match("<a><b>") #=> #<MatchData "<a>">
```

### Possessive Match[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Possessive+Match) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

A quantifier followed by `+` matches _possessively_: once it has matched it does not backtrack. They behave like greedy quantifiers, but having matched they refuse to “give up” their match even if this jeopardises the overall match.

```
/<.*><.+>/.match("<a><b>") #=> #<MatchData "<a><b>">
/<.*+><.+>/.match("<a><b>") #=> nil
/<.*><.++>/.match("<a><b>") #=> nil
```

## Capturing[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Capturing) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Parentheses can be used for _capturing_. The text enclosed by the _n_ th group of parentheses can be subsequently referred to with _n_. Within a pattern use the _backreference_`\n` (e.g. `\1`); outside of the pattern use `MatchData[n]` (e.g. `MatchData[1]`).

In this example, `'at'` is captured by the first group of parentheses, then referred to later with `\1`:

```
/[csh](..) [csh]\1 in/.match("The cat sat in the hat")
    #=> #<MatchData "cat sat in" 1:"at">
```

[`Regexp#match`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-match) returns a [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object which makes the captured text available with its \[\] method:

```
/[csh](..) [csh]\1 in/.match("The cat sat in the hat")[1] #=> 'at'
```

While Ruby supports an arbitrary number of numbered captured groups, only groups 1-9 are supported using the `\n` backreference syntax.

Ruby also supports `\0` as a special backreference, which references the entire matched string. This is also available at `MatchData[0]`. Note that the `\0` backreference cannot be used inside the regexp, as backreferences can only be used after the end of the capture group, and the `\0` backreference uses the implicit capture group of the entire match. However, you can use this backreference when doing substitution:

```
"The cat sat in the hat".gsub(/[csh]at/, '\0s')
  # => "The cats sats in the hats"
```

### Named Captures[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Named+Captures) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Capture groups can be referred to by name when defined with the `(?<` _name_`>)` or `(?'` _name_`')` constructs.

```
/\$(?<dollars>\d+)\.(?<cents>\d+)/.match("$3.67")
    #=> #<MatchData "$3.67" dollars:"3" cents:"67">
/\$(?<dollars>\d+)\.(?<cents>\d+)/.match("$3.67")[:dollars] #=> "3"
```

Named groups can be backreferenced with `\k<` _name_`>`, where _name_ is the group name.

```
/(?<vowel>[aeiou]).\k<vowel>.\k<vowel>/.match('ototomy')
    #=> #<MatchData "ototo" vowel:"o">
```

**Note**: A regexp can’t use named backreferences and numbered backreferences simultaneously. Also, if a named capture is used in a regexp, then parentheses used for grouping which would otherwise result in a unnamed capture are treated as non-capturing.

```
/(\w)(\w)/.match("ab").captures # => ["a", "b"]
/(\w)(\w)/.match("ab").named_captures # => {}

/(?<c>\w)(\w)/.match("ab").captures # => ["a"]
/(?<c>\w)(\w)/.match("ab").named_captures # => {"c"=>"a"}
```

When named capture groups are used with a literal regexp on the left-hand side of an expression and the `=~` operator, the captured text is also assigned to local variables with corresponding names.

```
/\$(?<dollars>\d+)\.(?<cents>\d+)/ =~ "$3.67" #=> 0
dollars #=> "3"
```

## Grouping[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Grouping) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Parentheses also _group_ the terms they enclose, allowing them to be quantified as one _atomic_ whole.

The pattern below matches a vowel followed by 2 word characters:

```
/[aeiou]\w{2}/.match("Caenorhabditis elegans") #=> #<MatchData "aen">
```

Whereas the following pattern matches a vowel followed by a word character, twice, i.e. `[aeiou]\w[aeiou]\w`: ‘enor’.

```
/([aeiou]\w){2}/.match("Caenorhabditis elegans")
    #=> #<MatchData "enor" 1:"or">
```

The `(?:`…`)` construct provides grouping without capturing. That is, it combines the terms it contains into an atomic whole without creating a backreference. This benefits performance at the slight expense of readability.

The first group of parentheses captures ‘n’ and the second ‘ti’. The second group is referred to later with the backreference `\2`:

```
/I(n)ves(ti)ga\2ons/.match("Investigations")
    #=> #<MatchData "Investigations" 1:"n" 2:"ti">
```

The first group of parentheses is now made non-capturing with ‘?:’, so it still matches ‘n’, but doesn’t create the backreference. Thus, the backreference `\1` now refers to ‘ti’.

```
/I(?:n)ves(ti)ga\1ons/.match("Investigations")
    #=> #<MatchData "Investigations" 1:"ti">
```

### Atomic Grouping[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Atomic+Grouping) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Grouping can be made _atomic_ with `(?>` _pat_`)`. This causes the subexpression _pat_ to be matched independently of the rest of the expression such that what it matches becomes fixed for the remainder of the match, unless the entire subexpression must be abandoned and subsequently revisited. In this way _pat_ is treated as a non-divisible whole. Atomic grouping is typically used to optimise patterns so as to prevent the regular expression engine from backtracking needlessly.

The `"` in the pattern below matches the first character of the string, then `.*` matches _Quote“_. This causes the overall match to fail, so the text matched by `.*` is backtracked by one position, which leaves the final character of the string available to match `"`

```
/".*"/.match('"Quote"')     #=> #<MatchData "\"Quote\"">
```

If `.*` is grouped atomically, it refuses to backtrack _Quote“_, even though this means that the overall match fails

```
/"(?>.*)"/.match('"Quote"') #=> nil
```

## Subexpression Calls[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Subexpression+Calls) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The `\g<` _name_`>` syntax matches the previous subexpression named _name_, which can be a group name or number, again. This differs from backreferences in that it re-executes the group rather than simply trying to re-match the same text.

This pattern matches a _(_ character and assigns it to the `paren` group, tries to call that the `paren` sub-expression again but fails, then matches a literal _)_:

```
/\A(?<paren>\(\g<paren>*\))*\z/ =~ '()'

/\A(?<paren>\(\g<paren>*\))*\z/ =~ '(())' #=> 0
# ^1
#      ^2
#           ^3
#                 ^4
#      ^5
#           ^6
#                      ^7
#                       ^8
#                       ^9
#                           ^10
```

01. Matches at the beginning of the string, i.e. before the first character.

02. Enters a named capture group called `paren`

03. Matches a literal _(_, the first character in the string

04. Calls the `paren` group again, i.e. recurses back to the second step

05. Re-enters the `paren` group

06. Matches a literal _(_, the second character in the string

07. Try to call `paren` a third time, but fail because doing so would prevent an overall successful match

08. Match a literal _)_, the third character in the string. Marks the end of the second recursive call

09. Match a literal _)_, the fourth character in the string

10. Match the end of the string


## Alternation[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Alternation) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The vertical bar metacharacter (`|`) combines several expressions into a single one that matches any of the expressions. Each expression is an _alternative_.

```
/\w(and|or)\w/.match("Feliformia") #=> #<MatchData "form" 1:"or">
/\w(and|or)\w/.match("furandi")    #=> #<MatchData "randi" 1:"and">
/\w(and|or)\w/.match("dissemblance") #=> nil
```

## Character Properties[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Character+Properties) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The `\p{}` construct matches characters with the named property, much like POSIX bracket classes.

- `/\p{Alnum}/` \- Alphabetic and numeric character

- `/\p{Alpha}/` \- Alphabetic character

- `/\p{Blank}/` \- Space or tab

- `/\p{Cntrl}/` \- Control character

- `/\p{Digit}/` \- Digit

- `/\p{Emoji}/` \- Unicode emoji

- `/\p{Graph}/` \- Non-blank character (excludes spaces, control characters, and similar)

- `/\p{Lower}/` \- Lowercase alphabetical character

- `/\p{Print}/` \- Like `\p{Graph}`, but includes the space character

- `/\p{Punct}/` \- Punctuation character

- `/\p{Space}/` \- Whitespace character (`[:blank:]`, newline, carriage return, etc.)

- `/\p{Upper}/` \- Uppercase alphabetical

- `/\p{XDigit}/` \- Digit allowed in a hexadecimal number (i.e., 0-9a-fA-F)

- `/\p{Word}/` \- A member of one of the following Unicode general category _Letter_, _Mark_, _Number_, _Connector\_Punctuation_

- `/\p{ASCII}/` \- A character in the ASCII character set

- `/\p{Any}/` \- Any Unicode character (including unassigned characters)

- `/\p{Assigned}/` \- An assigned character


A Unicode character’s _General Category_ value can also be matched with `\p{` _Ab_`}` where _Ab_ is the category’s abbreviation as described below:

- `/\p{L}/` \- ‘Letter’

- `/\p{Ll}/` \- ‘Letter: Lowercase’

- `/\p{Lm}/` \- ‘Letter: Mark’

- `/\p{Lo}/` \- ‘Letter: Other’

- `/\p{Lt}/` \- ‘Letter: Titlecase’

- `/\p{Lu}/` \- ‘Letter: Uppercase

- `/\p{Lo}/` \- ‘Letter: Other’

- `/\p{M}/` \- ‘Mark’

- `/\p{Mn}/` \- ‘Mark: Nonspacing’

- `/\p{Mc}/` \- ‘Mark: Spacing Combining’

- `/\p{Me}/` \- ‘Mark: Enclosing’

- `/\p{N}/` \- ‘Number’

- `/\p{Nd}/` \- ‘Number: Decimal Digit’

- `/\p{Nl}/` \- ‘Number: Letter’

- `/\p{No}/` \- ‘Number: Other’

- `/\p{P}/` \- ‘Punctuation’

- `/\p{Pc}/` \- ‘Punctuation: Connector’

- `/\p{Pd}/` \- ‘Punctuation: Dash’

- `/\p{Ps}/` \- ‘Punctuation: Open’

- `/\p{Pe}/` \- ‘Punctuation: Close’

- `/\p{Pi}/` \- ‘Punctuation: Initial Quote’

- `/\p{Pf}/` \- ‘Punctuation: Final Quote’

- `/\p{Po}/` \- ‘Punctuation: Other’

- `/\p{S}/` \- ‘Symbol’

- `/\p{Sm}/` \- ‘Symbol: Math’

- `/\p{Sc}/` \- ‘Symbol: Currency’

- `/\p{Sc}/` \- ‘Symbol: Currency’

- `/\p{Sk}/` \- ‘Symbol: Modifier’

- `/\p{So}/` \- ‘Symbol: Other’

- `/\p{Z}/` \- ‘Separator’

- `/\p{Zs}/` \- ‘Separator: Space’

- `/\p{Zl}/` \- ‘Separator: Line’

- `/\p{Zp}/` \- ‘Separator: Paragraph’

- `/\p{C}/` \- ‘Other’

- `/\p{Cc}/` \- ‘Other: Control’

- `/\p{Cf}/` \- ‘Other: Format’

- `/\p{Cn}/` \- ‘Other: Not Assigned’

- `/\p{Co}/` \- ‘Other: Private Use’

- `/\p{Cs}/` \- ‘Other: Surrogate’


Lastly, `\p{}` matches a character’s Unicode _script_. The following scripts are supported: _Arabic_, _Armenian_, _Balinese_, _Bengali_, _Bopomofo_, _Braille_, _Buginese_, _Buhid_, _Canadian\_Aboriginal_, _Carian_, _Cham_, _Cherokee_, _Common_, _Coptic_, _Cuneiform_, _Cypriot_, _Cyrillic_, _Deseret_, _Devanagari_, _Ethiopic_, _Georgian_, _Glagolitic_, _Gothic_, _Greek_, _Gujarati_, _Gurmukhi_, _Han_, _Hangul_, _Hanunoo_, _Hebrew_, _Hiragana_, _Inherited_, _Kannada_, _Katakana_, _Kayah\_Li_, _Kharoshthi_, _Khmer_, _Lao_, _Latin_, _Lepcha_, _Limbu_, _Linear\_B_, _Lycian_, _Lydian_, _Malayalam_, _Mongolian_, _Myanmar_, _New\_Tai\_Lue_, _Nko_, _Ogham_, _Ol\_Chiki_, _Old\_Italic_, _Old\_Persian_, _Oriya_, _Osmanya_, _Phags\_Pa_, _Phoenician_, _Rejang_, _Runic_, _Saurashtra_, _Shavian_, _Sinhala_, _Sundanese_, _Syloti\_Nagri_, _Syriac_, _Tagalog_, _Tagbanwa_, _Tai\_Le_, _Tamil_, _Telugu_, _Thaana_, _Thai_, _Tibetan_, _Tifinagh_, _Ugaritic_, _Vai_, and _Yi_.

Unicode codepoint U+06E9 is named “ARABIC PLACE OF SAJDAH” and belongs to the Arabic script:

```
/\p{Arabic}/.match("\u06E9") #=> #<MatchData "\u06E9">
```

All character properties can be inverted by prefixing their name with a caret (`^`).

Letter ‘A’ is not in the Unicode Ll (Letter; Lowercase) category, so this match succeeds:

```
/\p{^Ll}/.match("A") #=> #<MatchData "A">
```

## Anchors[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Anchors) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Anchors are metacharacter that match the zero-width positions between characters, _anchoring_ the match to a specific position.

- `^` \- Matches beginning of line

- `$` \- Matches end of line

- `\A` \- Matches beginning of string.

- `\Z` \- Matches end of string. If string ends with a newline, it matches just before newline

- `\z` \- Matches end of string

- `\G` \- Matches first matching position:

  In methods like `String#gsub` and `String#scan`, it changes on each iteration. It initially matches the beginning of subject, and in each following iteration it matches where the last match finished.


  ```
  "    a b c".gsub(/ /, '_')    #=> "____a_b_c"
  "    a b c".gsub(/\G /, '_')  #=> "____a b c"
  ```


  In methods like `Regexp#match` and `String#match` that take an (optional) offset, it matches where the search begins.


  ```
  "hello, world".match(/,/, 3)    #=> #<MatchData ",">
  "hello, world".match(/\G,/, 3)  #=> nil
  ```

- `\b` \- Matches word boundaries when outside brackets; backspace (0x08) when inside brackets

- `\B` \- Matches non-word boundaries

- `(?=` _pat_`)` \- _Positive lookahead_ assertion: ensures that the following characters match _pat_, but doesn’t include those characters in the matched text

- `(?!` _pat_`)` \- _Negative lookahead_ assertion: ensures that the following characters do not match _pat_, but doesn’t include those characters in the matched text

- `(?<=` _pat_`)` \- _Positive lookbehind_ assertion: ensures that the preceding characters match _pat_, but doesn’t include those characters in the matched text

- `(?<!` _pat_`)` \- _Negative lookbehind_ assertion: ensures that the preceding characters do not match _pat_, but doesn’t include those characters in the matched text

- `\K` \- _Match reset_: the matched content preceding `\K` in the regexp is excluded from the result. For example, the following two regexps are almost equivalent:


  ```
  /ab\Kc/ =~ "abc"     #=> 0
  /(?<=ab)c/ =~ "abc"  #=> 2
  ```


  These match same string and _$&_ equals `"c"`, while the matched position is different.

  As are the following two regexps:


  ```
  /(a)\K(b)\Kc/
  /(?<=(?<=(a))(b))c/
  ```


If a pattern isn’t anchored it can begin at any point in the string:

```
/real/.match("surrealist") #=> #<MatchData "real">
```

Anchoring the pattern to the beginning of the string forces the match to start there. ‘real’ doesn’t occur at the beginning of the string, so now the match fails:

```
/\Areal/.match("surrealist") #=> nil
```

The match below fails because although ‘Demand’ contains ‘and’, the pattern does not occur at a word boundary.

```
/\band/.match("Demand")
```

Whereas in the following example ‘and’ has been anchored to a non-word boundary so instead of matching the first ‘and’ it matches from the fourth letter of ‘demand’ instead:

```
/\Band.+/.match("Supply and demand curve") #=> #<MatchData "and curve">
```

The pattern below uses positive lookahead and positive lookbehind to match text appearing in tags without including the tags in the match:

```
/(?<=<b>)\w+(?=<\/b>)/.match("Fortune favours the <b>bold</b>")
    #=> #<MatchData "bold">
```

## Options[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Options) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

The end delimiter for a regexp can be followed by one or more single-letter options which control how the pattern can match.

- `/pat/i` \- Ignore case

- `/pat/m` \- Treat a newline as a character matched by `.`

- `/pat/x` \- Ignore whitespace and comments in the pattern

- `/pat/o` \- Perform `#{}` interpolation only once


`i`, `m`, and `x` can also be applied on the subexpression level with the `(?` _on_`-` _off_`)` construct, which enables options _on_, and disables options _off_ for the expression enclosed by the parentheses:

```
/a(?i:b)c/.match('aBc')   #=> #<MatchData "aBc">
/a(?-i:b)c/i.match('ABC') #=> nil
```

Additionally, these options can also be toggled for the remainder of the pattern:

```
/a(?i)bc/.match('abC') #=> #<MatchData "abC">
```

Options may also be used with `Regexp.new`:

```
Regexp.new("abc", Regexp::IGNORECASE)                     #=> /abc/i
Regexp.new("abc", Regexp::MULTILINE)                      #=> /abc/m
Regexp.new("abc # Comment", Regexp::EXTENDED)             #=> /abc # Comment/x
Regexp.new("abc", Regexp::IGNORECASE | Regexp::MULTILINE) #=> /abc/mi

Regexp.new("abc", "i")           #=> /abc/i
Regexp.new("abc", "m")           #=> /abc/m
Regexp.new("abc # Comment", "x") #=> /abc # Comment/x
Regexp.new("abc", "im")          #=> /abc/mi
```

## Free-Spacing Mode and Comments[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Free-Spacing+Mode+and+Comments) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

As mentioned above, the `x` option enables _free-spacing_ mode. Literal white space inside the pattern is ignored, and the octothorpe (`#`) character introduces a comment until the end of the line. This allows the components of the pattern to be organized in a potentially more readable fashion.

A contrived pattern to match a number with optional decimal places:

```
float_pat = /\A
    [[:digit:]]+ # 1 or more digits before the decimal point
    (\.          # Decimal point
        [[:digit:]]+ # 1 or more digits after the decimal point
    )? # The decimal point and following digits are optional
\Z/x
float_pat.match('3.14') #=> #<MatchData "3.14" 1:".14">
```

There are a number of strategies for matching whitespace:

- Use a pattern such as `\s` or `\p{Space}`.

- Use escaped whitespace such as `\`, i.e. a space preceded by a backslash.

- Use a character class such as `[ ]`.


Comments can be included in a non-`x` pattern with the `(?#` _comment_`)` construct, where _comment_ is arbitrary text ignored by the regexp engine.

Comments in regexp literals cannot include unescaped terminator characters.

## [`Encoding`](https://docs.ruby-lang.org/en/3.2/Encoding.html)[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Encoding) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Regular expressions are assumed to use the source encoding. This can be overridden with one of the following modifiers.

- `/` _pat_`/u` \- UTF-8

- `/` _pat_`/e` \- EUC-JP

- `/` _pat_`/s` \- Windows-31J

- `/` _pat_`/n` \- ASCII-8BIT


A regexp can be matched against a string when they either share an encoding, or the regexp’s encoding is _US-ASCII_ and the string’s encoding is ASCII-compatible.

If a match between incompatible encodings is attempted an `Encoding::CompatibilityError` exception is raised.

The `Regexp#fixed_encoding?` predicate indicates whether the regexp has a _fixed_ encoding, that is one incompatible with ASCII. A regexp’s encoding can be explicitly fixed by supplying `Regexp::FIXEDENCODING` as the second argument of `Regexp.new`:

```
r = Regexp.new("a".force_encoding("iso-8859-1"),Regexp::FIXEDENCODING)
r =~ "a\u3042"
   # raises Encoding::CompatibilityError: incompatible encoding regexp match
   #         (ISO-8859-1 regexp with UTF-8 string)
```

## Regexp Global Variables[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Regexp+Global+Variables) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Pattern matching sets some global variables :

- `$~` is equivalent to [`Regexp.last_match`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-last_match);

- `$&` contains the complete matched text;

- ``$``` contains string before match;

- `$'` contains string after match;

- `$1`, `$2` and so on contain text matching first, second, etc capture group;

- `$+` contains last capture group.


Example:

```
m = /s(\w{2}).*(c)/.match('haystack') #=> #<MatchData "stac" 1:"ta" 2:"c">
$~                                    #=> #<MatchData "stac" 1:"ta" 2:"c">
Regexp.last_match                     #=> #<MatchData "stac" 1:"ta" 2:"c">

$&      #=> "stac"
        # same as m[0]
$`      #=> "hay"
        # same as m.pre_match
$'      #=> "k"
        # same as m.post_match
$1      #=> "ta"
        # same as m[1]
$2      #=> "c"
        # same as m[2]
$3      #=> nil
        # no third group in pattern
$+      #=> "c"
        # same as m[-1]
```

These global variables are thread-local and method-local variables.

## Performance[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Performance) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

Certain pathological combinations of constructs can lead to abysmally bad performance.

Consider a string of 25 _a_ s, a _d_, 4 _a_ s, and a _c_.

```
s = 'a' * 25 + 'd' + 'a' * 4 + 'c'
#=> "aaaaaaaaaaaaaaaaaaaaaaaaadaaaac"
```

The following patterns match instantly as you would expect:

```
/(b|a)/ =~ s #=> 0
/(b|a+)/ =~ s #=> 0
/(b|a+)*/ =~ s #=> 0
```

However, the following pattern takes appreciably longer:

```
/(b|a+)*c/ =~ s #=> 26
```

This happens because an atom in the regexp is quantified by both an immediate `+` and an enclosing `*` with nothing to differentiate which is in control of any particular character. The nondeterminism that results produces super-linear performance. (Consult _Mastering Regular Expressions_ (3rd ed.), pp 222, by _Jeffery Friedl_, for an in-depth analysis). This particular case can be fixed by use of atomic grouping, which prevents the unnecessary backtracking:

```
(start = Time.now) && /(b|a+)*c/ =~ s && (Time.now - start)
   #=> 24.702736882
(start = Time.now) && /(?>b|a+)*c/ =~ s && (Time.now - start)
   #=> 0.000166571
```

A similar case is typified by the following example, which takes approximately 60 seconds to execute for me:

Match a string of 29 _a_ s against a pattern of 29 optional _a_ s followed by 29 mandatory _a_ s:

```
Regexp.new('a?' * 29 + 'a' * 29) =~ 'a' * 29
```

The 29 optional _a_ s match the string, but this prevents the 29 mandatory _a_ s that follow from matching. Ruby must then backtrack repeatedly so as to satisfy as many of the optional matches as it can while still matching the mandatory 29. It is plain to us that none of the optional matches can succeed, but this fact unfortunately eludes Ruby.

The best way to improve performance is to significantly reduce the amount of backtracking needed. For this case, instead of individually matching 29 optional _a_ s, a range of optional _a_ s can be matched all at once with _a{0,29}_:

```
Regexp.new('a{0,29}' + 'a' * 29) =~ 'a' * 29
```

## [`Timeout`](https://docs.ruby-lang.org/en/3.2/Timeout.html)[¶](https://docs.ruby-lang.org/en/3.2/Regexp.html\#class-Regexp-label-Timeout) [↑](https://docs.ruby-lang.org/en/3.2/Regexp.html\#top)

There are two APIs to set timeout. One is [`Regexp.timeout=`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-timeout-3D), which is process-global configuration of timeout for [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) matching.

```
Regexp.timeout = 3
s = 'a' * 25 + 'd' + 'a' * 4 + 'c'
/(b|a+)*c/ =~ s  #=> This raises an exception in three seconds
```

The other is timeout keyword of [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new).

```
re = Regexp.new("(b|a+)*c", timeout: 3)
s = 'a' * 25 + 'd' + 'a' * 4 + 'c'
/(b|a+)*c/ =~ s  #=> This raises an exception in three seconds
```

When using Regexps to process untrusted input, you should use the timeout feature to avoid excessive backtracking. Otherwise, a malicious user can provide input to [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) causing Denial-of-Service attack. Note that the timeout is not set by default because an appropriate limit highly depends on an application requirement and context.

EXTENDED


see [`Regexp.options`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-options) and [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

FIXEDENCODING


see [`Regexp.options`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-options) and [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

IGNORECASE


see [`Regexp.options`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-options) and [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

MULTILINE


see [`Regexp.options`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-options) and [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

NOENCODING


see [`Regexp.options`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-options) and [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

compile(\*args)

Alias for [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new)

escape(string) → new\_string
click to toggle source

Returns a new string that escapes any characters that have special meaning in a regular expression:

```
s = Regexp.escape('\*?{}.')      # => "\\\\\\*\\?\\{\\}\\."
```

For any string `s`, this call returns a [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object:

```
r = Regexp.new(Regexp.escape(s)) # => /\\\\\\\*\\\?\\\{\\\}\\\./
r.match(s)                       # => #<MatchData "\\\\\\*\\?\\{\\}\\.">
```

[`Regexp.quote`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-quote) is an alias for [`Regexp.escape`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-escape).

```
static VALUE
rb_reg_s_quote(VALUE c, VALUE str)
{
    return rb_reg_quote(reg_operand(str, TRUE));
}
```

json\_create(object)click to toggle source

Deserializes [`JSON`](https://docs.ruby-lang.org/en/3.2/JSON.html) string by constructing new [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) object with source `s` ( [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) or [`String`](https://docs.ruby-lang.org/en/3.2/String.html)) and options `o` serialized by `to_json`

```
# File ext/json/lib/json/add/regexp.rb, line 11
def self.json_create(object)
  new(object['s'], object['o'])
end
```

last\_match → matchdata or nil
click to toggle source

last\_match(n) → string or nil


last\_match(name) → string or nil


With no argument, returns the value of `$!`, which is the result of the most recent pattern match (see [Regexp Global Variables](https://docs.ruby-lang.org/en/3.2/Regexp.html#class-Regexp-label-Regexp+Global+Variables)):

```
/c(.)t/ =~ 'cat'  # => 0
Regexp.last_match # => #<MatchData "cat" 1:"a">
/a/ =~ 'foo'      # => nil
Regexp.last_match # => nil
```

With non-negative integer argument `n`, returns the \_n\_th field in the matchdata, if any, or nil if none:

```
/c(.)t/ =~ 'cat'     # => 0
Regexp.last_match(0) # => "cat"
Regexp.last_match(1) # => "a"
Regexp.last_match(2) # => nil
```

With negative integer argument `n`, counts backwards from the last field:

```
Regexp.last_match(-1)       # => "a"
```

With string or symbol argument `name`, returns the string value for the named capture, if any:

```
/(?<lhs>\w+)\s*=\s*(?<rhs>\w+)/ =~ 'var = val'
Regexp.last_match        # => #<MatchData "var = val" lhs:"var"rhs:"val">
Regexp.last_match(:lhs)  # => "var"
Regexp.last_match('rhs') # => "val"
Regexp.last_match('foo') # Raises IndexError.
```

```
static VALUE
rb_reg_s_last_match(int argc, VALUE *argv, VALUE _)
{
    if (rb_check_arity(argc, 0, 1) == 1) {
        VALUE match = rb_backref_get();
        int n;
        if (NIL_P(match)) return Qnil;
        n = match_backref_number(match, argv[0]);
        return rb_reg_nth_match(n, match);
    }
    return match_getter();
}
```

linear\_time?(re)
click to toggle source

linear\_time?(string, options = 0)


Returns `true` if matching against `re` can be done in linear time to the input string.

```
Regexp.linear_time?(/re/) # => true
```

Note that this is a property of the ruby interpreter, not of the argument regular expression. Identical regexp can or cannot run in linear time depending on your ruby binary. Neither forward nor backward compatibility is guaranteed about the return value of this method. Our current algorithm is (\*1) but this is subject to change in the future. Alternative implementations can also behave differently. They might always return false for everything.

(\*1): [doi.org/10.1109/SP40001.2021.00032](https://doi.org/10.1109/SP40001.2021.00032)

```
static VALUE
rb_reg_s_linear_time_p(int argc, VALUE *argv, VALUE self)
{
    struct reg_init_args args;
    VALUE re = reg_extract_args(argc, argv, &args);

    if (NIL_P(re)) {
        re = reg_init_args(rb_reg_alloc(), args.str, args.enc, args.flags);
    }

    return RBOOL(onig_check_linear_time(RREGEXP_PTR(re)));
}
```

new(string, options = 0, timeout: nil) → regexp
click to toggle source

new(regexp, timeout: nil) → regexp


With argument `string` given, returns a new regexp with the given string and options:

```
r = Regexp.new('foo') # => /foo/
r.source              # => "foo"
r.options             # => 0
```

Optional argument `options` is one of the following:

- A [`String`](https://docs.ruby-lang.org/en/3.2/String.html) of options:


```
Regexp.new('foo', 'i')  # => /foo/i
Regexp.new('foo', 'im') # => /foo/im
```

- The logical OR of one or more of the constants [`Regexp::EXTENDED`](https://docs.ruby-lang.org/en/3.2/Regexp.html#EXTENDED), [`Regexp::IGNORECASE`](https://docs.ruby-lang.org/en/3.2/Regexp.html#IGNORECASE), [`Regexp::MULTILINE`](https://docs.ruby-lang.org/en/3.2/Regexp.html#MULTILINE), and [`Regexp::NOENCODING`](https://docs.ruby-lang.org/en/3.2/Regexp.html#NOENCODING):


```
Regexp.new('foo', Regexp::IGNORECASE) # => /foo/i
Regexp.new('foo', Regexp::EXTENDED)   # => /foo/x
Regexp.new('foo', Regexp::MULTILINE)  # => /foo/m
Regexp.new('foo', Regexp::NOENCODING)  # => /foo/n
flags = Regexp::IGNORECASE | Regexp::EXTENDED |  Regexp::MULTILINE
Regexp.new('foo', flags)              # => /foo/mix
```

- `nil` or `false`, which is ignored.


If optional keyword argument `timeout` is given, its float value overrides the timeout interval for the class, [`Regexp.timeout`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-timeout). If `nil` is passed as +timeout, it uses the timeout interval for the class, [`Regexp.timeout`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-timeout).

With argument `regexp` given, returns a new regexp. The source, options, timeout are the same as `regexp`. `options` and `n_flag` arguments are ineffective. The timeout can be overridden by `timeout` keyword.

```
options = Regexp::MULTILINE
r = Regexp.new('foo', options, timeout: 1.1) # => /foo/m
r2 = Regexp.new(r)                           # => /foo/m
r2.timeout                                   # => 1.1
r3 = Regexp.new(r, timeout: 3.14)            # => /foo/m
r3.timeout                                   # => 3.14
```

[`Regexp.compile`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-compile) is an alias for [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new).

```
static VALUE
rb_reg_initialize_m(int argc, VALUE *argv, VALUE self)
{
    struct reg_init_args args;

    reg_extract_args(argc, argv, &args);
    reg_init_args(self, args.str, args.enc, args.flags);

    set_timeout(&RREGEXP_PTR(self)->timelimit, args.timeout);

    return self;
}
```

escape(string) → new\_string
click to toggle source

Returns a new string that escapes any characters that have special meaning in a regular expression:

```
s = Regexp.escape('\*?{}.')      # => "\\\\\\*\\?\\{\\}\\."
```

For any string `s`, this call returns a [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object:

```
r = Regexp.new(Regexp.escape(s)) # => /\\\\\\\*\\\?\\\{\\\}\\\./
r.match(s)                       # => #<MatchData "\\\\\\*\\?\\{\\}\\.">
```

[`Regexp.quote`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-quote) is an alias for [`Regexp.escape`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-escape).

```
static VALUE
rb_reg_s_quote(VALUE c, VALUE str)
{
    return rb_reg_quote(reg_operand(str, TRUE));
}
```

timeout → float or nil
click to toggle source

It returns the current default timeout interval for [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) matching in second. `nil` means no default timeout configuration.

```
static VALUE
rb_reg_s_timeout_get(VALUE dummy)
{
    double d = hrtime2double(rb_reg_match_time_limit);
    if (d == 0.0) return Qnil;
    return DBL2NUM(d);
}
```

timeout = float or nil
click to toggle source

It sets the default timeout interval for [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) matching in second. `nil` means no default timeout configuration. This configuration is process-global. If you want to set timeout for each [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html), use `timeout` keyword for `Regexp.new`.

```
Regexp.timeout = 1
/^a*b?a*$/ =~ "a" * 100000 + "x" #=> regexp match timeout (RuntimeError)
```

```
static VALUE
rb_reg_s_timeout_set(VALUE dummy, VALUE timeout)
{
    rb_ractor_ensure_main_ractor("can not access Regexp.timeout from non-main Ractors");

    set_timeout(&rb_reg_match_time_limit, timeout);

    return timeout;
}
```

try\_convert(object) → regexp or nil
click to toggle source

Returns `object` if it is a regexp:

```
Regexp.try_convert(/re/) # => /re/
```

Otherwise if `object` responds to `:to_regexp`, calls `object.to_regexp` and returns the result.

Returns `nil` if `object` does not respond to `:to_regexp`.

```
Regexp.try_convert('re') # => nil
```

Raises an exception unless `object.to_regexp` returns a regexp.

```
static VALUE
rb_reg_s_try_convert(VALUE dummy, VALUE re)
{
    return rb_check_regexp_type(re);
}
```

union(\*patterns) → regexp
click to toggle source

union(array\_of\_patterns) → regexp


Returns a new regexp that is the union of the given patterns:

```
r = Regexp.union(%w[cat dog])      # => /cat|dog/
r.match('cat')      # => #<MatchData "cat">
r.match('dog')      # => #<MatchData "dog">
r.match('cog')      # => nil
```

For each pattern that is a string, `Regexp.new(pattern)` is used:

```
Regexp.union('penzance')             # => /penzance/
Regexp.union('a+b*c')                # => /a\+b\*c/
Regexp.union('skiing', 'sledding')   # => /skiing|sledding/
Regexp.union(['skiing', 'sledding']) # => /skiing|sledding/
```

For each pattern that is a regexp, it is used as is, including its flags:

```
Regexp.union(/foo/i, /bar/m, /baz/x)
# => /(?i-mx:foo)|(?m-ix:bar)|(?x-mi:baz)/
Regexp.union([/foo/i, /bar/m, /baz/x])
# => /(?i-mx:foo)|(?m-ix:bar)|(?x-mi:baz)/
```

With no arguments, returns `/(?!)/`:

```
Regexp.union # => /(?!)/
```

If any regexp pattern contains captures, the behavior is unspecified.

```
static VALUE
rb_reg_s_union_m(VALUE self, VALUE args)
{
    VALUE v;
    if (RARRAY_LEN(args) == 1 &&
        !NIL_P(v = rb_check_array_type(rb_ary_entry(args, 0)))) {
        return rb_reg_s_union(self, v);
    }
    return rb_reg_s_union(self, args);
}
```

regexp == object → true or false


Returns `true` if `object` is another Regexp whose pattern, flags, and encoding are the same as `self`, `false` otherwise:

```
/foo/ == Regexp.new('foo')                          # => true
/foo/ == /foo/i                                     # => false
/foo/ == Regexp.new('food')                         # => false
/foo/ == Regexp.new("abc".force_encoding("euc-jp")) # => false
```

[`Regexp#eql?`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-eql-3F) is an alias for [`Regexp#==`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-3D-3D).

Alias for: [eql?](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-eql-3F)

regexp === string → true or false
click to toggle source

Returns `true` if `self` finds a match in `string`:

```
/^[a-z]*$/ === 'HELLO' # => false
/^[A-Z]*$/ === 'HELLO' # => true
```

This method is called in case statements:

```
s = 'HELLO'
case s
when /\A[a-z]*\z/; print "Lower case\n"
when /\A[A-Z]*\z/; print "Upper case\n"
else               print "Mixed case\n"
end # => "Upper case"
```

```
static VALUE
rb_reg_eqq(VALUE re, VALUE str)
{
    long start;

    str = reg_operand(str, FALSE);
    if (NIL_P(str)) {
        rb_backref_set(Qnil);
        return Qfalse;
    }
    start = rb_reg_search(re, str, 0, 0);
    return RBOOL(start >= 0);
}
```

regexp =~ string → integer or nil
click to toggle source

Returns the integer index (in characters) of the first match for `self` and `string`, or `nil` if none; also sets the [rdoc-ref:Regexp Global Variables](https://docs.ruby-lang.org/en/3.2/Regexp.html#class-Regexp-label-Regexp+Global+Variables):

```
/at/ =~ 'input data' # => 7
$~                   # => #<MatchData "at">
/ax/ =~ 'input data' # => nil
$~                   # => nil
```

Assigns named captures to local variables of the same names if and only if `self`:

- Is a regexp literal; see Regexp Literals.

- Does not contain interpolations; see [Regexp Interpolation](https://docs.ruby-lang.org/en/3.2/Regexp.html#class-Regexp-label-Regexp+Interpolation).

- Is at the left of the expression.


Example:

```
/(?<lhs>\w+)\s*=\s*(?<rhs>\w+)/ =~ '  x = y  '
p lhs # => "x"
p rhs # => "y"
```

Assigns `nil` if not matched:

```
/(?<lhs>\w+)\s*=\s*(?<rhs>\w+)/ =~ '  x = '
p lhs # => nil
p rhs # => nil
```

Does not make local variable assignments if `self` is not a regexp literal:

```
r = /(?<foo>\w+)\s*=\s*(?<foo>\w+)/
r =~ '  x = y  '
p foo # Undefined local variable
p bar # Undefined local variable
```

The assignment does not occur if the regexp is not at the left:

```
'  x = y  ' =~ /(?<foo>\w+)\s*=\s*(?<foo>\w+)/
p foo, foo # Undefined local variables
```

A regexp interpolation, `#{}`, also disables the assignment:

```
r = /(?<foo>\w+)/
/(?<foo>\w+)\s*=\s*#{r}/ =~ 'x = y'
p foo # Undefined local variable
```

```
VALUE
rb_reg_match(VALUE re, VALUE str)
{
    long pos = reg_match_pos(re, &str, 0, NULL);
    if (pos < 0) return Qnil;
    pos = rb_str_sublen(str, pos);
    return LONG2FIX(pos);
}
```

as\_json(\*)click to toggle source

Returns a hash, that will be turned into a [`JSON`](https://docs.ruby-lang.org/en/3.2/JSON.html) object and represent this object.

```
# File ext/json/lib/json/add/regexp.rb, line 17
def as_json(*)
  {
    JSON.create_id => self.class.name,
    'o'            => options,
    's'            => source,
  }
end
```

casefold?→ true or false
click to toggle source

Returns `true` if the case-insensitivity flag in `self` is set, `false` otherwise:

```
/a/.casefold?           # => false
/a/i.casefold?          # => true
/(?i:a)/.casefold?      # => false
```

```
static VALUE
rb_reg_casefold_p(VALUE re)
{
    rb_reg_check(re);
    return RBOOL(RREGEXP_PTR(re)->options & ONIG_OPTION_IGNORECASE);
}
```

encoding → encoding
click to toggle source

Returns the [`Encoding`](https://docs.ruby-lang.org/en/3.2/Encoding.html) object that represents the encoding of obj.

```
VALUE
rb_obj_encoding(VALUE obj)
{
    int idx = rb_enc_get_index(obj);
    if (idx < 0) {
        rb_raise(rb_eTypeError, "unknown encoding");
    }
    return rb_enc_from_encoding_index(idx & ENC_INDEX_MASK);
}
```

eql? == object -> true or falseclick to toggle source

Returns `true` if `object` is another Regexp whose pattern, flags, and encoding are the same as `self`, `false` otherwise:

```
/foo/ == Regexp.new('foo')                          # => true
/foo/ == /foo/i                                     # => false
/foo/ == Regexp.new('food')                         # => false
/foo/ == Regexp.new("abc".force_encoding("euc-jp")) # => false
```

[`Regexp#eql?`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-eql-3F) is an alias for [`Regexp#==`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-3D-3D).

```
VALUE
rb_reg_equal(VALUE re1, VALUE re2)
{
    if (re1 == re2) return Qtrue;
    if (!RB_TYPE_P(re2, T_REGEXP)) return Qfalse;
    rb_reg_check(re1); rb_reg_check(re2);
    if (FL_TEST(re1, KCODE_FIXED) != FL_TEST(re2, KCODE_FIXED)) return Qfalse;
    if (RREGEXP_PTR(re1)->options != RREGEXP_PTR(re2)->options) return Qfalse;
    if (RREGEXP_SRC_LEN(re1) != RREGEXP_SRC_LEN(re2)) return Qfalse;
    if (ENCODING_GET(re1) != ENCODING_GET(re2)) return Qfalse;
    return RBOOL(memcmp(RREGEXP_SRC_PTR(re1), RREGEXP_SRC_PTR(re2), RREGEXP_SRC_LEN(re1)) == 0);
}
```

Also aliased as: [==](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-3D-3D)

fixed\_encoding? → true or false
click to toggle source

Returns `false` if `self` is applicable to a string with any ASCII-compatible encoding; otherwise returns `true`:

```
r = /a/                                          # => /a/
r.fixed_encoding?                               # => false
r.match?("\u{6666} a")                          # => true
r.match?("\xa1\xa2 a".force_encoding("euc-jp")) # => true
r.match?("abc".force_encoding("euc-jp"))        # => true

r = /a/u                                        # => /a/
r.fixed_encoding?                               # => true
r.match?("\u{6666} a")                          # => true
r.match?("\xa1\xa2".force_encoding("euc-jp"))   # Raises exception.
r.match?("abc".force_encoding("euc-jp"))        # => true

r = /\u{6666}/                                  # => /\u{6666}/
r.fixed_encoding?                               # => true
r.encoding                                      # => #<Encoding:UTF-8>
r.match?("\u{6666} a")                          # => true
r.match?("\xa1\xa2".force_encoding("euc-jp"))   # Raises exception.
r.match?("abc".force_encoding("euc-jp"))        # => false
```

```
static VALUE
rb_reg_fixed_encoding_p(VALUE re)
{
    return RBOOL(FL_TEST(re, KCODE_FIXED));
}
```

hash → integer
click to toggle source

Returns the integer hash value for `self`.

Related: [`Object#hash`](https://docs.ruby-lang.org/en/3.2/Object.html#method-i-hash).

```
VALUE
rb_reg_hash(VALUE re)
{
    st_index_t hashval = reg_hash(re);
    return ST2FIX(hashval);
}
```

inspect → string
click to toggle source

Returns a nicely-formatted string representation of `self`:

```
/ab+c/ix.inspect # => "/ab+c/ix"
```

Related: [`Regexp#to_s`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-to_s).

```
static VALUE
rb_reg_inspect(VALUE re)
{
    if (!RREGEXP_PTR(re) || !RREGEXP_SRC(re) || !RREGEXP_SRC_PTR(re)) {
        return rb_any_to_s(re);
    }
    return rb_reg_desc(RREGEXP_SRC_PTR(re), RREGEXP_SRC_LEN(re), re);
}
```

match(string, offset = 0) → matchdata or nil
click to toggle source

match(string, offset = 0) {\|matchdata\| ... } → object


With no block given, returns the [`MatchData`](https://docs.ruby-lang.org/en/3.2/MatchData.html) object that describes the match, if any, or `nil` if none; the search begins at the given character `offset` in `string`:

```
/abra/.match('abracadabra')      # => #<MatchData "abra">
/abra/.match('abracadabra', 4)   # => #<MatchData "abra">
/abra/.match('abracadabra', 8)   # => nil
/abra/.match('abracadabra', 800) # => nil

string = "\u{5d0 5d1 5e8 5d0}cadabra"
/abra/.match(string, 7)          #=> #<MatchData "abra">
/abra/.match(string, 8)          #=> nil
/abra/.match(string.b, 8)        #=> #<MatchData "abra">
```

With a block given, calls the block if and only if a match is found; returns the block’s value:

```
/abra/.match('abracadabra') {|matchdata| p matchdata }
# => #<MatchData "abra">
/abra/.match('abracadabra', 4) {|matchdata| p matchdata }
# => #<MatchData "abra">
/abra/.match('abracadabra', 8) {|matchdata| p matchdata }
# => nil
/abra/.match('abracadabra', 8) {|marchdata| fail 'Cannot happen' }
# => nil
```

Output (from the first two blocks above):

```
#<MatchData "abra">
#<MatchData "abra">

 /(.)(.)(.)/.match("abc")[2] # => "b"
 /(.)(.)/.match("abc", 1)[2] # => "c"
```

```
static VALUE
rb_reg_match_m(int argc, VALUE *argv, VALUE re)
{
    VALUE result = Qnil, str, initpos;
    long pos;

    if (rb_scan_args(argc, argv, "11", &str, &initpos) == 2) {
        pos = NUM2LONG(initpos);
    }
    else {
        pos = 0;
    }

    pos = reg_match_pos(re, &str, pos, &result);
    if (pos < 0) {
        rb_backref_set(Qnil);
        return Qnil;
    }
    rb_match_busy(result);
    if (!NIL_P(result) && rb_block_given_p()) {
        return rb_yield(result);
    }
    return result;
}
```

match?(string) → true or false
click to toggle source

match?(string, offset = 0) → true or false


Returns `true` or `false` to indicate whether the regexp is matched or not without updating $~ and other related variables. If the second parameter is present, it specifies the position in the string to begin the search.

```
/R.../.match?("Ruby")    # => true
/R.../.match?("Ruby", 1) # => false
/P.../.match?("Ruby")    # => false
$&                       # => nil
```

```
static VALUE
rb_reg_match_m_p(int argc, VALUE *argv, VALUE re)
{
    long pos = rb_check_arity(argc, 1, 2) > 1 ? NUM2LONG(argv[1]) : 0;
    return rb_reg_match_p(re, argv[0], pos);
}
```

named\_captures → hash
click to toggle source

Returns a hash representing named captures of `self` (see [Named Captures](https://docs.ruby-lang.org/en/3.2/Regexp.html#class-Regexp-label-Named+Captures)):

- Each key is the name of a named capture.

- Each value is an array of integer indexes for that named capture.


Examples:

```
/(?<foo>.)(?<bar>.)/.named_captures # => {"foo"=>[1], "bar"=>[2]}
/(?<foo>.)(?<foo>.)/.named_captures # => {"foo"=>[1, 2]}
/(.)(.)/.named_captures             # => {}
```

```
static VALUE
rb_reg_named_captures(VALUE re)
{
    regex_t *reg = (rb_reg_check(re), RREGEXP_PTR(re));
    VALUE hash = rb_hash_new_with_size(onig_number_of_names(reg));
    onig_foreach_name(reg, reg_named_captures_iter, (void*)hash);
    return hash;
}
```

names → array\_of\_names
click to toggle source

Returns an array of names of captures (see [Named Captures](https://docs.ruby-lang.org/en/3.2/Regexp.html#class-Regexp-label-Named+Captures)):

```
/(?<foo>.)(?<bar>.)(?<baz>.)/.names # => ["foo", "bar", "baz"]
/(?<foo>.)(?<foo>.)/.names          # => ["foo"]
/(.)(.)/.names                      # => []
```

```
static VALUE
rb_reg_names(VALUE re)
{
    VALUE ary;
    rb_reg_check(re);
    ary = rb_ary_new_capa(onig_number_of_names(RREGEXP_PTR(re)));
    onig_foreach_name(RREGEXP_PTR(re), reg_names_iter, (void*)ary);
    return ary;
}
```

options → integer
click to toggle source

Returns an integer whose bits show the options set in `self`.

The option bits are:

```
Regexp::IGNORECASE # => 1
Regexp::EXTENDED   # => 2
Regexp::MULTILINE  # => 4
```

Examples:

```
/foo/.options    # => 0
/foo/i.options   # => 1
/foo/x.options   # => 2
/foo/m.options   # => 4
/foo/mix.options # => 7
```

Note that additional bits may be set in the returned integer; these are maintained internally internally in `self`, are ignored if passed to [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new), and may be ignored by the caller:

Returns the set of bits corresponding to the options used when creating this regexp (see [`Regexp::new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new) for details). Note that additional bits may be set in the returned options: these are used internally by the regular expression code. These extra bits are ignored if the options are passed to [`Regexp::new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new):

```
r = /\xa1\xa2/e                 # => /\xa1\xa2/
r.source                        # => "\\xa1\\xa2"
r.options                       # => 16
Regexp.new(r.source, r.options) # => /\xa1\xa2/
```

```
static VALUE
rb_reg_options_m(VALUE re)
{
    int options = rb_reg_options(re);
    return INT2NUM(options);
}
```

source → string
click to toggle source

Returns the original string of `self`:

```
/ab+c/ix.source # => "ab+c"
```

[`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) escape sequences are retained:

```
/\x20\+/.source  # => "\\x20\\+"
```

Lexer escape characters are not retained:

```
/\//.source  # => "/"
```

```
static VALUE
rb_reg_source(VALUE re)
{
    VALUE str;

    rb_reg_check(re);
    str = rb_str_dup(RREGEXP_SRC(re));
    return str;
}
```

timeout → float or nil
click to toggle source

It returns the timeout interval for [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) matching in second. `nil` means no default timeout configuration.

This configuration is per-object. The global configuration set by [`Regexp.timeout=`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-timeout-3D) is ignored if per-object configuration is set.

```
re = Regexp.new("^a*b?a*$", timeout: 1)
re.timeout               #=> 1.0
re =~ "a" * 100000 + "x" #=> regexp match timeout (RuntimeError)
```

```
static VALUE
rb_reg_timeout_get(VALUE re)
{
    rb_reg_check(re);
    double d = hrtime2double(RREGEXP_PTR(re)->timelimit);
    if (d == 0.0) return Qnil;
    return DBL2NUM(d);
}
```

to\_json(\*args)click to toggle source

Stores class name ( [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html)) with options `o` and source `s` ( [`Regexp`](https://docs.ruby-lang.org/en/3.2/Regexp.html) or [`String`](https://docs.ruby-lang.org/en/3.2/String.html)) as [`JSON`](https://docs.ruby-lang.org/en/3.2/JSON.html) string

```
# File ext/json/lib/json/add/regexp.rb, line 27
def to_json(*args)
  as_json.to_json(*args)
end
```

to\_s → string
click to toggle source

Returns a string showing the options and string of `self`:

```
r0 = /ab+c/ix
s0 = r0.to_s # => "(?ix-m:ab+c)"
```

The returned string may be used as an argument to [`Regexp.new`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-c-new), or as interpolated text for a [Regexp literal](https://docs.ruby-lang.org/en/3.2/regexp_rdoc.html#label-Regexp+Literal):

```
r1 = Regexp.new(s0) # => /(?ix-m:ab+c)/
r2 = /#{s0}/        # => /(?ix-m:ab+c)/
```

Note that `r1` and `r2` are not equal to `r0` because their original strings are different:

```
r0 == r1  # => false
r0.source # => "ab+c"
r1.source # => "(?ix-m:ab+c)"
```

Related: [`Regexp#inspect`](https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-inspect).

```
static VALUE
rb_reg_to_s(VALUE re)
{
    return rb_reg_str_with_term(re, '/');
}
```

~ rxp → integer or nil
click to toggle source

Equivalent to `rxp =~ $_`:

```
$_ = "input data"
~ /at/ # => 7
```

```
VALUE
rb_reg_match2(VALUE re)
{
    long start;
    VALUE line = rb_lastline_get();

    if (!RB_TYPE_P(line, T_STRING)) {
        rb_backref_set(Qnil);
        return Qnil;
    }

    start = rb_reg_search(re, line, 0, 0);
    if (start < 0) {
        return Qnil;
    }
    start = rb_str_sublen(line, start);
    return LONG2FIX(start);
}
```