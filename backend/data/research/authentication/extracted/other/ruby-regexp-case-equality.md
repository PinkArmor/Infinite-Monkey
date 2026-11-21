# Case expression uses pattern match, not string equality

Source: Ruby 3.2 Regexp#===
Original URL: https://docs.ruby-lang.org/en/3.2/Regexp.html#method-i-3D-3D-3D
Raw file: raw/other/ruby/docs-ruby-lang-org-en-3-2-Regexp-html-utm-source-chatgpt-com.md

## Rule

`Regexp#===` returns true when the regexp finds a match in the string. `case` calls `===`. A branch written `when /admin/` therefore succeeds for any string that contains that pattern. `role == "admin"` succeeds only for that exact string.

```ruby
/^[A-Z]*$/ === 'HELLO' # => true
```

## Same shape

Any authentication check written as `case value when /pattern/`. The pattern decides which identities pass. An equality check on the same value accepts only the exact string.
