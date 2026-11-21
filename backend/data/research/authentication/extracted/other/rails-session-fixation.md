# Login keeps the session id from before authentication

Source: Ruby on Rails security guide, session fixation
Original URL: https://guides.rubyonrails.org/security.html#session-fixation
Raw file: raw/other/ruby/guides-rubyonrails-org-security-html-utm-source-chatgpt-com.md

## Rule

If login accepts the session id the client already sent, that id becomes the authenticated session. Issuing a new id and dropping the old one closes that path. In Rails the call is `reset_session`.

## Same shape

Any login that writes the user into the session id that arrived with the request. The id can be one the caller chose before they knew the password.
