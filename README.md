# gitproxy

A git server in front of GitHub or another one, with your login behind it, for
programs that should not have your login. It decides by rules what may be fetched
and pushed, and writes it down. It is made for coding agents in sandboxes, and works
with the normal `git`.

- **It looks into a push** before the server hears about it: branches, new, forced or
  deleted, changed files, commits, authors, messages, signatures, sizes and contents.
  All commits count, not only the last state.
- **Sessions.** Every client gets a token of its own, with its own rules and an end.
  The real token stays in the proxy.
- **Rules** allow, deny, or ask a person, and limit how often. `git push` shows their
  messages.
- **An audit log** in JSON lines: who, what, which rule, and how it ended.

```
go build -o bin/gitproxy ./cmd/gitproxy
bin/gitproxy -config example.yaml       # -check only looks for mistakes
```

[example.yaml](example.yaml) shows most settings, and `config.go` explains all of them.

## Use it with git

Addresses stay as they are; git goes to the proxy instead:

```
git config --global url."http://HOST:7010/".insteadOf https://github.com/
git config --global http.http://HOST:7010/.extraHeader "Authorization: Bearer <token of the session>"
```

## Sessions

```
curl -H "Authorization: Bearer $GITPROXY_ADMIN" localhost:7011/sessions \
  -d '{"name":"agent 7","policy":"agent","vars":{"repo":["o/r"],"branch":["task/7"]},"labels":{"task":"t1"},"seconds":3600}'
```

`DELETE /sessions` with `{"token": "..."}` ends one. In Go: `gitproxy.New`, `Open` or
`OpenWith`, `CloseSession`, and `Options.Ask` decides about what a rule wants to ask.

## What to know

- A push is refused as a whole when one branch in it is.
- The first push that has to be looked into fetches the commits of the repository, not
  its files. Later ones only fetch what is new.
- Fetching is decided by repository. There is no way to hide a branch.
- A merge commit counts as changing all files that it brings in.
- Git LFS and signed pushes are not supported; they are refused.

## License

[MIT](LICENSE)
