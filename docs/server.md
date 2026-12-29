# Server

The Koda Cloud server is one Go binary. It stores ciphertext, verifies who is talking to it, orders messages, and enforces limits. It holds no key that can decrypt anything it stores.

---

## 1. Why Go

- **One static binary** with no runtime, built for amd64 and arm64 with one command. Running a server is downloading a file or pulling an image.
- **Small and steady under many open connections.** Every online device holds a WebSocket; goroutines keep that cheap.
- **Most of what it needs is in the standard library**: HTTP and routing, TLS, Ed25519, SHA-256, constant-time comparison, fuzzing. Fewer dependencies means less code to trust in a project whose promise is privacy.
- **It stays buildable.** Code written now still compiles in years.

---

## 2. Layout

```
server/
  cmd/koda-cloud/        main: config, wiring, signals, graceful shutdown
  internal/config/       configuration from file and environment, validated at start
  internal/httpapi/      routes, middleware (limits, auth, request ids, panics), error codes
  internal/auth/         challenges, sessions, device-chain checks
  internal/chain/        device chain verification (signatures, sequence, previous hash)
  internal/syncstore/    feeds, ops, cursors, acknowledgements, snapshots, compaction
  internal/blobs/        content-addressed blob storage (database or filesystem)
  internal/pairing/      pairing mailboxes: codes, participant tokens, waiting reads
  internal/friends/      what the server checks of friends on its own: account cards, hand-overs, usernames
  internal/live/         the live connection's hub: who is online, hints, routing sealed self and mls frames, clock answers
  internal/limits/       plans, quotas and rate limits
  internal/store/        database access (generated with sqlc), migrations; friendships, mail and MLS delivery (key
                         packages, per-group epoch ordering, fan-out) are transactions here
  internal/health/       /ping and /v1/status
  internal/apierr/       the stable error codes
  internal/ids/          128-bit ids and their base32 form
  internal/sig/          the signature profile: contexts, strict key and signature checks
  internal/strictpb/     strict validation of signed protobuf payloads
  internal/wire/cloudv1/ code generated from proto/
  migrations/            SQL migrations, numbered, forward only, one directory per database
tools/                   a separate Go module pinning the build tools (sqlc, buf, protoc-gen-go, govulncheck)
```

`internal/blobs` arrives with its milestone; its table is already in the first migration. Pairing replaced its placeholder tables in migration 3, snapshots theirs in migration 5, friends and MLS theirs in migration 8.

**Dependencies, each justified:**

| Package | Why |
|---|---|
| `github.com/coder/websocket` | A small, maintained WebSocket implementation with context support |
| `modernc.org/sqlite` | SQLite without cgo, so the binary stays static |
| `github.com/jackc/pgx/v5` | PostgreSQL |
| `google.golang.org/protobuf` | The wire format |
| `go.yaml.in/yaml/v3` | The configuration file is YAML and the standard library has no YAML decoder; this is the maintained successor of `gopkg.in/yaml.v3`, and its `KnownFields` mode is what lets unknown keys be refused |
| `filippo.io/edwards25519` | Checking that Ed25519 public keys are of prime order needs point arithmetic the standard library does not export; this is the same code `crypto/ed25519` uses internally |
| `github.com/sqlc-dev/sqlc` (build time only) | Typed queries generated from SQL; no hand-built query strings |
| `github.com/bufbuild/buf`, `google.golang.org/protobuf/cmd/protoc-gen-go` (build time only) | Lint and generate the Go code from `proto/` without a separately installed `protoc` |
| `golang.org/x/vuln/cmd/govulncheck` (build time only) | The vulnerability check CI runs |

Build-time tools are pinned in `tools/go.mod` and run with `go tool`, so they never enter the server's own module graph and every contributor gets the same versions. Generated code is checked in, so building the server needs only Go. Anything else needs a reason in the commit that adds it.

---

## 3. Storage

- **SQLite** (WAL mode with `synchronous=FULL`, so a committed revocation survives a power loss; foreign keys on for every connection; every write transaction `BEGIN IMMEDIATE`) for a single server; **PostgreSQL** when `database_url` is set. SQL differs slightly between the two, so each has its own migration directory and query file with the same numbers, tables, columns, constraints and query names, and sqlc generates code for each. The transactional logic is written once over both; a parity test checks the two stay in step, and the store tests run against both (PostgreSQL when `KODA_CLOUD_TEST_DATABASE_URL` is set).
- **Locking.** Every transaction that changes an account's chain, devices or sessions takes the account's lock first (`SELECT ... FOR UPDATE` on PostgreSQL; the database write lock on SQLite), so appends, removals and logins on one account are serialized. What touches more than one account (friends, letters, groups) takes its locks in one order, so transactions cannot deadlock: accounts in id order, then a username, then groups in id order, then the mail queues of devices in id order (`internal/store/change.go`).
- **What is stored:** accounts (id, created, plan, the wrapped recovery bundle and recovery public key), every AIK public key each account has had, the device chain links, device public keys, when each device last opened a session, session token hashes, spent challenge hashes until they expire, one-time registration code hashes, recovery grant hashes (valid for 10 minutes), pairing mailboxes (code and participant token hashes, opaque message bodies; open for 10 minutes at most), key updates (sealed to one device each, kept while that device is active), feeds and ops (ciphertext), snapshots (ciphertext), blobs (ciphertext, or a path to it), account cards (public keys, signed), usernames and the names held after a change, invites (secret hashes), friend requests and who declined them, friendships, blocks, the hellos friends sealed to each other, MLS key packages, MLS groups (kind, owner, epoch and member devices, and a hash of the last commit), each device's mail (sealed letters, and MLS Welcomes, commits and messages, until the device has them or 30 days pass), usage counters, and the server's challenge MAC key.
- **What that tells the server:** which accounts are friends, who is in a group with whom, and when they write to each other, but nothing of what they say, play or are called beside the username ([security.md](security.md)).
- **What is never stored:** plaintext of anything a device sent but a username, session tokens, invite secrets, registration codes, IP addresses, user agents.
- Ownership is enforced by the schema: sessions, feeds, snapshots, acknowledgements, key updates, key packages and group members reference `(account_id, device_id)` together, so a row can never pair a device with another account. Removed devices keep their row for the account's lifetime, so a device id or key is never reused. Removing a device deletes its mail, its key packages and its places in groups in the same transaction. Deleting an account deletes everything of it, what waits for others included; only its username stays, held for 30 days by a row that names nobody.
- **Compaction** runs with the janitor, and for one account after it acknowledges or completes a snapshot: ops covered by the newest snapshot of their collection that every other active device has acknowledged, unfinished snapshots past their hour, restore points past the account's restore days, and, while an account is over its sync storage, its oldest restore points (spec/v1/sync.md). Also expired sessions, challenges, mailboxes, recovery grants and invites; username holds, friend requests and mail past 30 days; key packages past 80 days; and groups nobody used: a room after 7 days, an activity group after 90, a shared playlist after 3 years.
- **The janitor** runs every `janitor_interval` (10 minutes by default, section 4). It deletes expired rows, then compacts every account for half the interval at most and never more than 5 minutes; an unfinished pass carries on at the next run. It skips its database work when no request (other than `/ping`) has come in since its last successful run, so an idle server does not touch its database at all; rows that expired meanwhile go at the first run after traffic resumes. Nothing relies on the deletion: every read of a session, challenge, mailbox or recovery grant checks its expiry itself, so an expired row is refused whether or not it is still there. Idle rate-limit buckets, held in memory, are dropped every 10 minutes whatever the interval.
- **Blobs** live in the database by default, or in a directory (`blob_dir`) for larger servers. An S3-compatible store can be added behind the same interface.
- **Backups** hold what the database holds: nothing the server can decrypt, but usernames and who is friends with whom, so they are kept encrypted. [`backup/`](../backup/README.md) makes a checked, encrypted copy of a PostgreSQL database every day and restores one.

---

## 4. Configuration

A YAML file (`--config`), with every key also settable from the environment as `KODA_CLOUD_<KEY>`: nested keys join with `_` (`KODA_CLOUD_TLS_CERT_FILE`), lists are comma separated (`KODA_CLOUD_TRUSTED_PROXIES`), plans are `KODA_CLOUD_PLANS_<PLAN>_<FIELD>` and `KODA_CLOUD_PLANS_DEFAULT`, rate limits `KODA_CLOUD_RATE_LIMITS_<NAME>_PER_MINUTE` and `_BURST`. The environment overrides the file. The server refuses to start with an invalid or unknown key, in the file or the environment, and logs the effective configuration without secrets or addresses. A `plans` section replaces the built-in plans (the example below) entirely.

```yaml
listen: "127.0.0.1:8080"                  # the default. Plain HTTP on any other address is refused
                                          # unless public_url is https and trusted_proxies names the
                                          # TLS proxy in front; or set tls below
public_url: "https://cloud.example.org"   # what QR codes and invite links contain; also the server's
                                          # identity in authentication, so it must be the URL clients use.
                                          # https, except http://localhost for development
public_url_aliases: []                    # other addresses of this same server that devices may be
                                          # configured with (at most 4); signatures for any of them are
                                          # accepted (spec/v1/auth.md)
database_url: ""                          # empty: SQLite at data_dir/koda-cloud.db
data_dir: "./data"
blob_dir: ""                              # empty: blobs in the database
trusted_proxies: []                       # CIDRs whose X-Forwarded-For is believed
tls:                                      # only when terminating TLS itself
  cert_file: ""
  key_file: ""
registration: open                        # open | invite | closed
metrics:
  listen: ""                              # empty: off; otherwise a separate address (not built yet:
  token: ""                               # a non-empty listen is refused for now)
maintenance: false                        # true: the API answers 503 maintenance; /ping and /v1/status still answer
log_level: info                           # debug | info | warn | error
janitor_interval: 10m                     # how often expired rows are deleted and the sync log compacted:
                                          # a Go duration from 1m to 24h (section 3)
rate_limits:                              # optional overrides of the built-in buckets, by name
  ip_auth: { per_minute: 30, burst: 30 }

plans:
  default: free
  free:
    devices: 3
    restore_days: 7
    blob_mb: 50
    sync_mb: 50
    room_size: 2
    open_rooms: 1
    server_smart_features: false
    upload_alerts_channels: 0
    friends: 200                          # optional, 200 when absent; at most 5000
    shared_playlists: 20                  # optional, 20 when absent; at most 1000
  pro:
    devices: 10
    restore_days: 365
    blob_mb: 1000
    sync_mb: 500
    room_size: 20
    open_rooms: 5
    server_smart_features: true
    upload_alerts_channels: 500
    friends: 200
    shared_playlists: 20
```

`sync_mb` is the encrypted library: ops and snapshots, with their restore points. It is small next to media. Every op is padded to at least 256 bytes, so a heavy listener's history grows by about 25 KB a day, and compaction keeps only recent ops; a snapshot holds about 100 bytes per play, so a few MB for a year of heavy listening, and playlists, likes and settings stay under 1 MB. Restore points are the bulk: a copy of each changed snapshot for every week or so kept. The defaults leave years of room for typical use: 50 MB with 7 restore days, 500 MB with 365. Over the limit, new ops wait while compaction drops the oldest restore points first (spec/v1/sync.md).

`janitor_interval` (`KODA_CLOUD_JANITOR_INTERVAL`) is a Go duration from `1m` to `24h`. A database that suspends after some minutes idle is woken by the janitor at most once per interval in which requests came in, and not at all while the server is idle; a longer interval, a few hours, lets it sleep more. The cost is that expired rows and unfinished snapshots stay on disk longer (refused on read either way, and an unfinished snapshot's bytes count against its account until its next acknowledgement or the janitor's run), and restore points past their days go up to one interval later.

### Running it

The binary needs nothing beside its configuration and `data_dir`. Either run it directly (`go build -o bin/koda-cloud ./cmd/koda-cloud`, then `bin/koda-cloud --config koda-cloud.yaml`) or as the container `server/Dockerfile` builds, whose data lives in the `/data` volume. Either way it sits behind a TLS proxy that serves `public_url` and forwards to it (`trusted_proxies` names the proxy), or terminates TLS itself with `tls`. The proxy must pass WebSocket upgrades (`/v1/live`) and request bodies of up to 7 MB: a letter carries a sealed copy for each of a friend's devices. The public URL is part of every account's identity on the server (auth.md), so it must not change once devices have signed in. If devices were set up with another address of the same server, list it in `public_url_aliases` rather than changing `public_url`.

An account whose plan the configuration no longer defines gets the default plan, never fewer rights to its data. With `registration: invite`, `koda-cloud registration-code [--valid 168h]` prints a one-time code; the server keeps only its hash.

A self-hosted server can set `default` to a plan with every limit raised. Plans are assigned to accounts by the server's admin command or by a billing integration (section 7); the apps only read the result.

---

## 5. Limits

### Account limits
From the account's plan, checked on every write that would cross one, answered with `403 limit_reached` and the limit's name. A plan's `devices` is 1 to 1000, and no account has more than 1000 active devices even through recovery, so a removal's key updates always fit one request (spec/v1/keys.md). Going over a limit after a plan ends never deletes data: extra devices become read-only (they can pull, not push), and writes that would grow storage are refused until usage is back under. Friends, rooms and shared playlists past a new limit stay; only new ones are refused.

| Limit | Checked when |
|---|---|
| `friends` | A request, and its acceptance, of both accounts |
| `open_rooms`, `shared_playlists` | An account starts a room or a shared playlist, or is handed one |
| `room_size` | A commit adds a device to a room, or a room is handed over (the new owner's plan counts); member devices are counted |

Some bounds are the same for every plan, and answered the same way: 20 open invites (`invites`), 50 friend requests waiting (`friend_requests`), 5000 blocks (`blocks`), 10 activity groups (`activity_groups`; the devices of an account settle on one) and 2000 devices in a group (`group_devices`). A device's mail is not refused when it is full: past 2000 items or 32 MB the oldest goes.

### Rate limits
Token buckets, in memory, per key:

| Key | Applies to |
|---|---|
| IP address | Account creation, challenges, pairing (and, tighter, pairing joins), invite and username lookups, `/v1/status`, and every request carrying a session token, counted before the token is looked up |
| Device | Every authenticated request and live connection hello (`device`); clock, self and mls frames on the live connection (`live_frame`) |
| Account | Pushes, blob uploads, invites created, username lookups (`account_username_lookup`) and changes (`account_username_change`), friend requests (`account_friend_request`), letters (`account_letter`) |
| Mailbox | Messages posted to one pairing mailbox |

A limited request gets `429 rate_limited` with `retry_after_ms`; a limited live frame is dropped and answered with an `error` frame carrying the same. The server holds at most 10,000 live connections; past that an upgrade gets `503 rate_limited`. The hub that tracks them is in one process's memory, so a server runs as one instance (spec/v1/live.md). Limits are generous for real use and tight for scripts; the numbers live in code (`internal/limits/ratelimit.go`) with a comment on each, and can be overridden in configuration under `rate_limits`. IPv6 addresses are keyed by their /64. Server-wide buckets also cap login signature checks (`server_auth`) and new pairing mailboxes (`server_pairing_open`), so a flood from many addresses cannot become unbounded work or rows. Each limiter holds a bounded number of keys; when full it drops buckets that have refilled and, if that is not enough, refuses new keys rather than growing.

### Abuse
- Pairing codes (40 bits, 10 minutes) and invite ids are long enough that guessing one is hopeless within their life and the rate limits; joins have their own tighter per-IP limit (`ip_pairing_join`). A code guessed or seen anyway only gives a place in the mailbox: pairing in place of a device still needs the digits the person compares to match (spec/v1/pairing.md).
- `registration: invite` makes account creation need a server invite code, for a server run for a household or a group of friends.
- There are no public profiles and no search for people: no list, no prefix match, no suggestions. A stranger who knows an exact username, or holds an invite link, can read that account's card, which is public keys and the hand-overs between them, and send one sealed request. Everything else, the device chain included, is for friends and for members of a group in common.
- Usernames are optional. Guessing them is held back per account and per address. A name given up is held for 30 days, so nobody takes it over at once, and names that could pass for the people who run a server are reserved (`internal/friends/username.go`).
- Declining a request or blocking someone is never told to them: the request looks sent until its 30 days are over, and a username or invite of someone who blocked them is `not_found`.

---

## 6. Health and status

| Endpoint | Behaviour |
|---|---|
| `GET /ping` | `200 text/plain "pong"`. Touches no storage and no locks, is never logged, and is exempt from authentication. It is what uptime monitors and keep-alive pings call. |
| `GET /v1/status` | `200 application/json` with `status` (`ok`, `degraded`, `maintenance`), `version`, `commit`, `protocols`, `collections` (the sync collections it accepts; an app writes `inbox`, `own_playlists`, `keep_offline` and `friends` only to a server that lists them), `started_at` (ms), the default plan's limits (`limits`, named as in `GET /v1/account`), the optional features (`features.registration`, and `features.friends`, true on a server with everything of [spec/v1/friends.md](../spec/v1/friends.md)), and per-check results (`checks.database.status`, `checks.blob_store.status`: `ok` or `fail`). `degraded` when a check fails, still with status 200 so a status page can show which part is down; `maintenance` when configured or while shutting down. Check results are reused for 5 s. Rate limited per IP. |
| Metrics | Off by default. When `metrics.listen` is set, Prometheus metrics on that separate address, behind `metrics.token`: request counts and latencies by route, open connections, queue depths. No per-account labels. |

A future status page reads `/v1/status` on a schedule and records the history itself; the server keeps no uptime history.

---

## 7. Plans and billing

### The operator's console

`koda-cloud admin` is the operator's console: a web page it serves on a loopback address of the operator's own computer (`127.0.0.1:7070` by default), reading and writing the configured database directly. It is never part of the public server, so nothing about it is reachable from the internet, and it works the same whatever runs the server.

```sh
KODA_CLOUD_DATABASE_URL=postgres://... koda-cloud admin --server https://cloud.example.org
```

- **What it shows**: accounts by username and random id, found by the start of either, with when each was created, its plan, its active devices, when each was last seen and how much mail waits for it, its sync and file storage against the plan, its stored changes and snapshots, and how many friends, open rooms and shared playlists it has; server-wide counts, activity for the last 30 days, and the database's size (PostgreSQL). For friends: friendships, requests, invitations, blocks, shared playlists and waiting mail, counted, and the rooms open now with how many are in each. With `--server`, the public server's `/v1/status` as the apps see it. Never a ciphertext, a key or a device's name, which are sealed (chain.md, "Labels"), and never who is friends or in a room with whom: the operator could read that from the database (security.md section 7), but the console's work does not need it.
- **What it changes**: an account's plan (any plan in its configuration, or back to the default), deleting an account (the same cascade as the account's own deletion, confirmed by typing the id's first 6 characters), and registration codes (made with a lifetime of 1 to 365 days and shown once, listed by hash, withdrawn).
- **Its configuration must match the server's.** It reads plans and the registration mode from its own configuration, like the server. With `--server` it compares the default plan's limits and the registration mode with what the server says, and names each one that differs.
- **It never upgrades the database.** It and `registration-code` refuse a database older than they are: the server alone runs migrations, since a server does not start against a database newer than itself.
- **Access**: it listens only on a loopback IP and refuses other `Host` headers (DNS rebinding). Each start makes a random 256-bit token and prints a link carrying it; opening the link trades it for an `HttpOnly`, `SameSite=Strict` cookie, compared in constant time. Changes also need the console's own `Origin` and a JSON body of at most 4 KB, decoded strictly. Pages carry a CSP of `'self'` only. It logs that a plan changed or an account was deleted, never which.

### Billing

Billing is **not part of the server**. It is a separate service that, when a payment changes, calls the server's admin API to set an account's plan:

- `POST /admin/v1/accounts/{id}/plan` on a separate listen address, authenticated with a token from configuration, never exposed on the public address.
- The billing service knows a customer and an account id. The server never knows a name, email or payment detail, so a breach of one never joins the two.
- A person links their account to a purchase by a one-time code the app shows, so the billing service never learns anything else about the account.

---

## 8. Hardening

- **HTTP**: read header timeout 5 s, read timeout 30 s, write timeout 30 s, idle timeout 120 s, max header 16 KB, max body per route (section 7 of the protocol). Every handler runs under a context deadline.
- **Headers**: `Strict-Transport-Security` (when serving TLS, or when `public_url` is https), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and `Content-Security-Policy: default-src 'none'` on every response, and an `X-Request-Id` the server generates (never one a client sent). No CORS: there are no browser clients in `v1`.
- **Proxies**: `X-Forwarded-For` is honoured only from `trusted_proxies`, so a client cannot forge its address to slip past rate limits.
- **Queries** only through sqlc-generated code with parameters. No string-built SQL anywhere. The one place SQL runs without sqlc is the migration runner executing the embedded, numbered migration files at start: those files are the schema sqlc itself reads, and nothing from a request reaches them.
- **Secrets** compared with `crypto/subtle`. Tokens and hashes never appear in logs, errors or panics; a panic handler logs the route and request id only.
- **Logs** are structured (`log/slog`, JSON) with request id, route pattern (never the raw path), status and duration. No bodies, tokens, ids of accounts at info level, or IP addresses; the HTTP server's own error log, which can name client addresses, is reduced to a debug line without its text.
- **Process**: runs as a non-root user, needs no capabilities, writes only to `data_dir`. The container image is distroless, read-only root filesystem, no shell.
- **Shutdown**: on SIGTERM it stops accepting, sends `bye{maintenance}` to live connections, finishes in-flight requests for up to 20 s, then closes the database cleanly.

---

## 9. Testing

- **Unit tests** for every package, `go test -race` in CI.
- **Fuzz tests** for every decoder and every request handler's input parsing, run in CI for a fixed time and continuously on a schedule.
- **Protocol vectors** from `spec/vectors/`: the server checks the same chain links, challenges and envelopes the clients produce.
- **Adversarial tests**: forged chain links, replayed challenges, wrong sequence numbers, oversized and deeply nested messages, a second participant in a mailbox, commits racing for one MLS epoch.
- **Integration tests** run the real binary against SQLite and PostgreSQL with clients from `core/` driving it.

---

## 10. Release

- Versions follow semantic versioning; the protocol version is separate and changes rarely.
- Builds are reproducible (`-trimpath`, pinned toolchain, `CGO_ENABLED=0`), for linux, macOS and Windows on amd64 and arm64.
- Every binary and container image is signed, with an SBOM and checksums published beside it.
- CI gates: `go vet`, `staticcheck`, `govulncheck`, `go mod verify`, tests with `-race`, fuzz smoke run, migration check against both databases.
- Migrations are forward only and run at start; a server never starts against a database newer than itself.
