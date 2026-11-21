# Interface value compared with nil

Source: Go FAQ
Original URL: https://go.dev/doc/faq#nil_error
Raw file: raw/other/go/go_nil.md

## Rule

An interface value is nil only when it holds neither a type nor a value. A nil pointer stored inside an interface still has a concrete type, so the interface compares unequal to nil.

```go
func returnsError() error {
    var p *MyError = nil
    if bad() {
        p = ErrBad
    }
    return p // interface is (*MyError, nil), not nil
}
```

Returning a bare `nil` is the value that compares equal to nil.

## Same shape

Any authentication check that puts a user, session, or error pointer into an interface and then asks whether that interface is nil. The pointer can be nil while the interface check still succeeds.
