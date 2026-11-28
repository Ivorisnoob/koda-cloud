# Contributing to Koda Cloud

Thanks for wanting to help. Koda Cloud is early, so the most useful contributions right now are reviews of the design - [docs/security.md](docs/security.md) and [docs/protocol.md](docs/protocol.md) - and tests that try to break the server.

## Before you start

- **Open an issue first** for anything larger than a small fix, so the approach is agreed before you spend time on it.
- **Read [CLAUDE.md](CLAUDE.md).** Despite the name it is the project's rulebook for everyone: the invariants (the server never decrypts, no YouTube credentials, no media, limits live in config, and the rest) and the working rules. A change that breaks an invariant is not merged, even when its tests pass.

## Making a change

```sh
cd server
go vet ./...
CGO_ENABLED=1 go test -race ./...          # -race needs a C compiler
cd ../tools && go tool govulncheck -C ../server ./...
```

- **A change to the wire or to security updates `docs/`, `spec/` and the test vectors in the same pull request.** A change that would weaken a guarantee in `docs/security.md` needs agreement in an issue first.
- **Database access goes through sqlc-generated queries**; no SQL built from strings. Edit `queries.sql` for both SQLite and PostgreSQL and regenerate (see [server/README.md](server/README.md)).
- **Protobuf fields are only added.** A removed field's number is reserved forever.
- **Every decoder is bounded and has a fuzz test.**
- **Standard library first.** A new dependency needs a reason in the pull request.
- **Never log** bodies, ciphertext, tokens, codes or IP addresses.
- No emojis in code, comments, docs or logs.

## Commits and pull requests

- Write the subject in the imperative, 72 characters or fewer, naming what changed for someone reading `git log` later. Add a body when the reason is not obvious.
- Keep a pull request to one change. CI must pass.

## License

By contributing, you agree that your contribution is licensed under the [GNU General Public License v3.0](LICENSE), the same as the rest of the project.
