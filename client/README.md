# koda-client

Koda Cloud for the apps: one device's account (keys, the verified chain, feeds, pending ops), every request and response body of the API, pairing, and sync, built on `koda-core`. The app does the networking; this crate makes and checks everything it sends and receives.

It is a static library with a two-function C ABI, so Swift, Kotlin (JNI) and C# (P/Invoke) bind the same pair with no generated code:

```c
uint8_t *koda_call(const uint8_t *request, size_t len, size_t *out_len);
void koda_free(uint8_t *ptr, size_t len);
```

A request is `{"method": "...", "params": {...}}`; the answer is `{"ok": {...}}` or `{"error": {"kind", "message"}}`. Bytes are base64, ids hex, times milliseconds. Accounts and pairing attempts live behind numeric handles. The keys file (`account.files` → `keys`) holds the device keys and account secrets and belongs in the platform keystore; the state file holds nothing secret.

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run --example e2e -- http://localhost:8090     # against a local server, end to end
```

## Methods

| Method | Params | Answer |
|---|---|---|
| `origin` | `url` | `origin`, canonical (auth.md) |
| `account.create` | `origin`, `now_ms` | `account`, `words` (24, show once), `body` for `POST /v1/accounts` |
| `account.open` / `.close` / `.files` / `.info` | `keys`, `state` / `account` | handle / - / `keys`, `state` / origin, ids, head, epoch, `pending`, `devices` |
| `account.challenge`, `account.session`, `session.read` | `account` / `account`, `challenge` (the `ChallengeResponse`) / `body` | bodies for `POST /v1/auth/challenge` and `/session`; `token`, `expires_ms` |
| `account.chain_after`, `account.chain_page` | `account` / `account`, `body` | `after` for `GET /v1/chain` (null: from genesis) / `has_more`; every link verified |
| `account.write` | `account`, `collection`, `change`, `now_ms` | the op's clock: `hlc_ms`, `hlc_count`, `device_id` |
| `account.push`, `account.pushed` | `account` / `account`, `count` | `body` for `POST /v1/sync/push` and its `count`, or null / - |
| `account.cursor`, `account.pull`, `account.retry` | `account` / `account`, `body`, `now_ms` | `cursor` / `changes` (`collection`, `device_id`, `hlc_ms`, `hlc_count`, `change`), `has_more`, `need_chain`, `refused` |
| `account.ack`, `account.acked` | `account` | `body` for `POST /v1/sync/ack` or null / - |
| `mailbox.open_read`, `mailbox.join`, `mailbox.join_read`, `mailbox.post`, `mailbox.messages_read` | bodies, `code`, `seq` + `message` | the pairing mailbox's bodies (pairing.md, "The mailbox"); `mailbox_url` is the id's URL form |
| `pair.existing` | `account`, `mailbox_id`, `now_ms` | `pair` (this device adds the new one) |
| `pair.new` | `origin`, `mailbox_id`, `now_ms` | `pair` and `outputs` (this device joins) |
| `pair.receive`, `pair.confirm`, `pair.appended`, `pair.installed` | `pair`, `body` / `now_ms` | `outputs` |
| `pair.account`, `pair.chain_fetched` | `pair`, `account_id` / `pair`, `now_ms` | the joining account's handle, to sign in and fetch the chain into / `outputs` |
| `pair.status`, `pair.finished_again`, `pair.append_refused`, `pair.cancel`, `pair.close` | `pair` | state, step 6 again, ending |

Pairing outputs are `post` (`seq`, `body`: post it to the mailbox), `digits` (show them), `append` (`body` for `POST /v1/chain`, then `pair.appended`), `fetch_chain` (`account_id`: `pair.account`, sign in, fetch the chain, `pair.chain_fetched`), `install` (the joining account now holds the secrets: keep its files, then `pair.installed`) and `done`.

Collections' `change` bytes are the app's, as spec/v1/collections.md writes them.
