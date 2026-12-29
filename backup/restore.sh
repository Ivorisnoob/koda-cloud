#!/usr/bin/env bash
# Restores an encrypted backup into an empty database.
#
# restore.sh FILE KEY_FILE          opens the backup and checks it, and changes nothing
# DATABASE_URL=... restore.sh FILE KEY_FILE
#                                   restores it into that database, which must have no Koda Cloud
#                                   tables. All of it goes in, or none.
#
# Needs age and PostgreSQL's psql and pg_restore, no older than the backup's PostgreSQL.
set -euo pipefail
umask 077

fail() { echo "$*" >&2; exit 1; }

[ $# -eq 2 ] || fail "Usage: [DATABASE_URL=...] $0 FILE KEY_FILE"
for tool in age psql pg_restore; do
  command -v "$tool" >/dev/null || fail "$tool is not installed."
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
dump="$work/koda-cloud.dump"

age --decrypt --identity "$2" --output "$dump" "$1" || fail "This key does not open this backup."
# Writing it all out as SQL reads every row, which listing its contents would not.
pg_restore --file=/dev/null "$dump" || fail "This pg_restore cannot read the backup. It may be too old."
echo "The backup opens and reads to its end."

if [ -z "${DATABASE_URL:-}" ]; then
  echo "No DATABASE_URL, so nothing was restored."
  exit 0
fi

export PGSSLMODE="${PGSSLMODE:-require}"
# Never on top of a database in use: it would mix two histories.
[ "$(psql "$DATABASE_URL" -XAtc "SELECT to_regclass('public.schema_migrations') IS NULL")" = t ] \
  || fail "That database could not be read, or already holds Koda Cloud. Use an empty one."

pg_restore --dbname="$DATABASE_URL" --schema=public --no-owner --no-acl \
  --single-transaction --exit-on-error "$dump"
psql "$DATABASE_URL" -XAtc "SELECT 'Restored ' || count(*) || ' accounts.' FROM public.accounts"
