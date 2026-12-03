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
| `account.create` | `origin`, `now_ms`, and optionally `name`, `platform` (this device's label, sealed into its genesis entry) | `account`, `words` (24, show once), `body` for `POST /v1/accounts` |
| `account.open` / `.close` / `.files` / `.info` | `keys`, `state` / `account` | handle / - / `keys`, `state` / origin, ids, head, epoch, `pending`, `devices`, `keys` (as `account.apply_key_updates` says) |
| `account.challenge`, `account.session`, `session.read` | `account` / `account`, `challenge` (the `ChallengeResponse`) / `body` | bodies for `POST /v1/auth/challenge` and `/session`; `token`, `expires_ms` |
| `account.chain_after`, `account.chain_page` | `account` / `account`, `body` | `after` for `GET /v1/chain` (null: from genesis) / `has_more`; every link verified |
| `account.write` | `account`, `collection`, `change`, `now_ms` | the op's clock: `hlc_ms`, `hlc_count`, `device_id` |
| `account.push`, `account.pushed` | `account` / `account`, `count` | `body` for `POST /v1/sync/push` and its `count`, or null / - |
| `account.cursor`, `account.pull`, `account.retry` | `account` / `account`, `body`, `now_ms` | `cursor` / `changes` (`collection`, `device_id`, `hlc_ms`, `hlc_count`, `change`), `has_more`, `need_chain`, `refused` |
| `account.ack`, `account.acked` | `account` | `body` for `POST /v1/sync/ack` or null / - |
| `account.key_updates_after`, `account.key_updates_page`, `account.apply_key_updates` | `account` / `account`, `body` / `account` | `after` for `GET /v1/key-updates` / `has_more` / `keys`: `current`, `missing` (fetch them) or `none` |
| `account.rename` | `account`, `device_id`, `name` (1 to 64 bytes), `platform` (`android`, `ios`, `macos`, `windows`), `now_ms` | `body` for `POST /v1/chain`, then `account.chain_written`. A device that joined by pairing names itself this way once installed; `account.info`'s `devices` show every `name` and `platform` this device can read |
| `account.remove_device`, `account.rotate_epoch` | `account`, `device_id`, `now_ms` / `account`, `now_ms` | `body` for `POST /v1/chain`: the link, the re-sealed bundle and a key update for every remaining device. Then `account.chain_written`, or on any refusal `account.chain_refused` |
| `account.replace_recovery`, `account.recovery_replaced` | `account` | `words` (the new 24, show once) and `body` for `PUT /v1/recovery/bundle` / - after its `204` |
| `account.delete` | `account`, `challenge` (from `POST /v1/account/delete-challenge`) | `body` for `DELETE /v1/account` |
| `recovery.word_list` | - | `words`: BIP-39's English list, the only words recovery words are spelt with, to check and complete them as they are typed |
| `recovery.start`, `recovery.challenge`, `recovery.bundle`, `recovery.take_bundle` | `origin`, `words` / `recovery` / `recovery`, `challenge` / `recovery`, `body` | handle / bodies for `POST /v1/recovery/challenge` and `/bundle` / `token`, the grant |
| `recovery.chain_after`, `recovery.chain_page`, `recovery.add_device`, `recovery.done`, `recovery.close` | `recovery` / + `body` / + optional `name`, `platform`, `now_ms` / `recovery` | `after` for `GET /v1/recovery/chain` (with the grant) / `has_more` / `body` for `POST /v1/recovery/device` (the bundle is checked against the chain first) / `account`: sign in, then `account.rotate_epoch` at once |
| `account.snapshot_due` | `account`, `now_ms` | `collections` due a snapshot (about 1,000 ops, or a week) |
| `account.snapshot`, `account.snapshot_part`, `account.snapshot_uploaded` | `account`, `collection`, `body` (the state, collections.md "Snapshots"), `now_ms` / `account`, `n` / `account` | `body` for `POST /v1/sync/snapshots` and its `parts` / `body` for `PUT /v1/sync/snapshots/{id}/parts/{n}` / - |
| `snapshot.created` | `body` (the `201` answer to `POST /v1/sync/snapshots`) | `snapshot_id` (URL form, for the parts' paths), `expires_ms` (every part must be up by then) |
| `account.snapshot_pick`, `account.snapshot_take_part`, `account.snapshot_restore` | `account`, `body` (the `ListSnapshotsResponse`), `collection` / `account`, `n`, `body` / `account` | `snapshot_id` (URL form, or null when the device already has the collection) and `parts` / - / `collection` and `body` to apply, its heads restored so the ops they cover are skipped |
| `account.push_stale` | `account` | after `stale_epoch` on a push, once the chain and key updates are fetched: `rewritten` (the waiting ops were written again under the new epoch) or false (the next pushes carry one op at a time until one is refused again) |
| `mailbox.open_read`, `mailbox.join`, `mailbox.join_read`, `mailbox.post`, `mailbox.messages_read` | bodies, `code`, `seq` + `message` | the pairing mailbox's bodies (pairing.md, "The mailbox"); `mailbox_url` is the id's URL form |
| `pair.existing` | `account`, `mailbox_id`, `now_ms` | `pair` (this device adds the new one) |
| `pair.new` | `origin`, `mailbox_id`, `now_ms` | `pair` and `outputs` (this device joins) |
| `pair.receive`, `pair.confirm`, `pair.appended`, `pair.installed` | `pair`, `body` / `now_ms` | `outputs` |
| `pair.account`, `pair.chain_fetched` | `pair`, `account_id` / `pair`, `now_ms` | the joining account's handle, to sign in and fetch the chain into / `outputs` |
| `pair.status`, `pair.finished_again`, `pair.append_refused`, `pair.cancel`, `pair.close` | `pair` | state, step 6 again, ending |

Pairing outputs are `post` (`seq`, `body`: post it to the mailbox), `digits` (show them), `append` (`body` for `POST /v1/chain`, then `pair.appended`), `fetch_chain` (`account_id`: `pair.account`, sign in, fetch the chain and then the key updates, `pair.chain_fetched`; the key updates let N join an account whose epoch or AIK moved during the pairing), `install` (the joining account now holds the secrets: keep its files, then `pair.installed`) and `done`.

Collections' `change` bytes, and a snapshot's `body`, are the app's, as spec/v1/collections.md writes them. A new device restores each collection's current snapshot (`GET /v1/sync/snapshots?collection=<c>`, `account.snapshot_pick`) before it pulls.
