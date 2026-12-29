# Backups

A daily copy of a Koda Cloud server's PostgreSQL database: encrypted, tried out before it is kept, and stored where only the operator can reach it. It runs on GitHub Actions, so nothing of the operator's has to be switched on.

The database holds nothing the server can decrypt, but it does hold usernames, who is friends with whom and when devices sync ([docs/security.md](../docs/security.md)). So a copy never leaves the job unencrypted, and never goes to a repository others can read.

## What a run does

1. Refuses to start if the repository it runs in is not private.
2. Dumps Koda Cloud's tables with the `pg_dump` of the server's own PostgreSQL version, in one read-only transaction.
3. Restores the dump into a throwaway database with no network, and compares its tables and schema version with the original.
4. Encrypts it to your public [age](https://age-encryption.org) key. GitHub never has the private one, so nothing there can open a copy.
5. Saves it as a release of the private repository, checks that it arrived whole, and only then deletes the oldest past `keep` (30).

Any failure turns the run red, opens an issue in the private repository and leaves the older copies alone. A database without a single account counts as a failure, so a wiped one never pushes out the good copies.

## Setting it up

You need [`gh`](https://cli.github.com) and `age` (`brew install gh age`).

1. **Make the key.** This prints the public half, which starts with `age1`:

   ```sh
   age-keygen -o koda-cloud-backup-key.txt
   ```

   Save the whole file in a password manager, and a second copy somewhere else. **Without it no backup can ever be opened**, and nobody can make it again.

2. **Make a private repository** for the copies, with [`workflow.example.yml`](workflow.example.yml) as `.github/workflows/backup.yml`. Put the full id of the commit of this repository you want to run in place of `FULL_COMMIT_SHA`.

3. **Give it the public key and the database's address.** The second command asks for the address, so it stays out of your shell's history:

   ```sh
   gh variable set BACKUP_RECIPIENT -R you/your-backups --body "$(age-keygen -y koda-cloud-backup-key.txt)"
   gh secret set DATABASE_URL -R you/your-backups
   ```

   The address must be reachable over IPv4, and must be a direct or session connection: `pg_dump` does not work through a transaction pooler. A role that can only read (`pg_read_all_data`) is enough.

4. **Run it once** (Actions, Backup, Run workflow), then try the copy it made as below. A backup is only proven once your own key has opened one.

## Trying a copy

With PostgreSQL's client tools (`brew install postgresql@17`, or the version the run names):

```sh
gh release download -R you/your-backups --pattern '*.age'      # the newest
./restore.sh koda-cloud-....dump.age koda-cloud-backup-key.txt
```

With no `DATABASE_URL` set, this opens the copy, reads it to its end and changes nothing.

## Restoring

1. Stop the server, or set `maintenance: true`, so nothing is written meanwhile.
2. Make a new, empty PostgreSQL database. `restore.sh` refuses one that already holds Koda Cloud; keep the broken one until everything works.
3. Restore into it. Either all of it goes in, or none:

   ```sh
   read -rs DATABASE_URL && export DATABASE_URL    # paste the new database's address
   ./restore.sh koda-cloud-....dump.age koda-cloud-backup-key.txt
   ```

4. Point the server's `database_url` at the new database and start it. Its `public_url` must stay the same.

**What a restore cannot undo.** The server goes back to the moment of the copy, but devices do not. One that synced since then has numbered changes the restored server never saw, so its next push is refused with `sequence_conflict` ([spec/v1/sync.md](../spec/v1/sync.md)). Its library stays on the device. A device removed since the copy is back on the server until it is removed again. So a restore is for a lost database, not for undoing a mistake.

Accounts deleted since a copy was made are still in that copy, until it is itself deleted: with the defaults, 30 days later.

## Files

| File | What it does |
|---|---|
| `action.yml` | The GitHub action |
| `backup.sh` | Dumps, checks and encrypts. Needs docker and age |
| `publish.sh` | Saves a copy as a release and deletes the oldest |
| `restore.sh` | Opens a copy, and restores it into an empty database |
| `test.sh` | Checks that a restored copy is identical to its source. CI runs it on every change |
