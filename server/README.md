# Koda Cloud server

The Go server described in [docs/server.md](../docs/server.md). It needs Go (the version in `go.mod`) and nothing else to build: generated code is checked in.

## Build

```sh
cd server
CGO_ENABLED=0 go build -trimpath -o bin/koda-cloud ./cmd/koda-cloud
```

## Run locally

With no configuration it listens on `127.0.0.1:8080`, uses `http://localhost:8080` as its public URL, and keeps a SQLite database in `./data`. It refuses plain HTTP on other addresses unless `public_url` is https and `trusted_proxies` names the TLS proxy in front of it.

```sh
./bin/koda-cloud                                  # or: go run ./cmd/koda-cloud
./bin/koda-cloud --config koda-cloud.example.yaml
KODA_CLOUD_LISTEN=127.0.0.1:9000 ./bin/koda-cloud
./bin/koda-cloud version
./bin/koda-cloud registration-code --valid 24h    # for registration: invite
curl http://localhost:8080/ping
curl http://localhost:8080/v1/status
```

It stops cleanly on SIGTERM or Ctrl+C, finishing in-flight requests for up to 20 seconds.

## Test

```sh
cd server
go vet ./...
CGO_ENABLED=1 go test -race ./...                  # -race needs a C compiler
go test ./internal/chain -run '^$' -fuzz FuzzVerifyAppend -fuzztime 30s   # one fuzz target; see each package
```

The store tests also run against PostgreSQL when `KODA_CLOUD_TEST_DATABASE_URL` names a database they may fill, for example `postgres://koda:koda@localhost/koda_test`.

`KODA_BENCH=1 go test ./internal/store -run TestPushTimings -v` prints how long full pushes take, to compare two versions. With a database a network away, the trips to it are most of the time.

## Regenerate

Tool versions are pinned in [`../tools/go.mod`](../tools/go.mod); run them from `tools/`:

```sh
cd tools
go tool buf lint ../proto
go tool buf generate ../proto --template ../proto/buf.gen.yaml   # proto/ -> server/internal/wire/cloudv1
go tool sqlc generate -f ../server/sqlc.yaml                     # queries -> server/internal/store/*/
go tool govulncheck -C ../server ./...
```

Test vectors in `spec/vectors/` are regenerated from the server's tests:

```sh
cd server
go test ./internal/chain -run TestVectors -update
go test ./internal/auth -run TestVectors -update
cd ../spec/gen && go test ./... -update             # pairing, made outside the server
```
