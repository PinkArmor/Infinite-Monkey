# Form parser reads the body only for a form content type

Source: Go net/http, Request.ParseForm
Original URL: https://pkg.go.dev/net/http#Request.ParseForm
Raw file: raw/other/go/go_http.md

## Rule

`ParseForm` fills `Form` from the URL query. For POST, PUT, and PATCH it also reads the body into `PostForm` and `Form` when the content type is `application/x-www-form-urlencoded`. Body values override query values.

For every other method, or when the content type is not that form type, the body is not read. `PostForm` is then a non-nil empty map.

## Same shape

Any authentication check that reads `Form` or `PostForm`. A field sent under another content type, including JSON, is absent from the map. An absent field and a field the parser skipped look the same to the check.
