# 2026-12-26: a redirect passes the URL on

- Tried: a node and a web server that do what they like, against `fetch` and `progress show --url`
  (standing `store-cli` role)
- Scope: 16 cases: redirects, answers of any size, answers that never end or break off, error
  objects with control characters
- Yield: the messages no longer showed the URL of the node, but the HTTP library sent it as
  `Referer` to the server that a redirect points to, API key included. That is its default, and it
  removes only a user name and a password. Its time limit starts again with every piece of an answer
  that is read as a stream, so one byte every two seconds kept `progress show` running. `fetch` read
  1 GB of code into memory until an allocation failed. An error field of `null`, as in JSON-RPC 1.0,
  counted as an error.
- Retry of: 2026-12-26-stored-code-has-no-checksum.md, which only looked at what is printed
- Killed by: -
- Worth retrying: yes, after an update of the HTTP library, and for each new use of it
- Evidence: `cli_http.rs`, the tests of `read_answer` in `util.rs`. Nine rules broken on purpose are
  each noticed. The fetched output for four mainnet contracts is unchanged.
