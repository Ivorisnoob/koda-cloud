#!/usr/bin/env bash
# Copies a Koda Cloud PostgreSQL database into one encrypted file.
#
# The dump is restored into a throwaway database before it is encrypted, so a file that comes out
# of here is known to restore. This machine only ever has the public half of the key: it can make
# backups and cannot open them.
#
# DATABASE_URL  the database to copy. Read only, in one transaction.
# RECIPIENT     the age public key to encrypt to (age1...).
# OUT_DIR       where the encrypted file goes. Defaults to the current directory.
#
# Needs docker and age.
# The commands in single quotes are expanded inside a container.
# shellcheck disable=SC2016
set -euo pipefail
umask 077

fail() { echo "::error::$*" >&2; exit 1; }

# A secret pasted with a newline at its end is still the same address.
DATABASE_URL="$(printf %s "${DATABASE_URL:-}" | tr -d '[:space:]')"
RECIPIENT="$(printf %s "${RECIPIENT:-}" | tr -d '[:space:]')"
OUT_DIR="${OUT_DIR:-.}"
export DATABASE_URL

[ -n "$DATABASE_URL" ] || fail "No database address. Set the DATABASE_URL secret."
case "$RECIPIENT" in
  age1*) ;;
  AGE-SECRET-KEY-*) fail "The recipient is the private key. Make a new key pair and set the public one (age1...)." ;;
  *) fail "The recipient is not an age public key (age1...)." ;;
esac

work="$(mktemp -d)"
check="koda-cloud-backup-check-$$"
cleanup() {
  docker rm -fv "$check" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# The address goes in by name, so it is on no command line outside the container. Encrypted unless
# the address itself says otherwise.
client() {
  docker run --rm --network host -e DATABASE_URL -e PGSSLMODE=require -e PGCONNECT_TIMEOUT=30 \
    "postgres:$major" sh -c "$1"
}

# pg_dump must not be older than the server, so the server says which one to use.
major=17
version="$(client 'psql "$DATABASE_URL" -XAtc "SHOW server_version_num"')" || fail "Could not reach the database."
major=$((version / 10000))
echo "The database runs PostgreSQL $major."

facts="SELECT (SELECT count(*) FROM pg_tables WHERE schemaname = 'public'), (SELECT max(version) FROM public.schema_migrations)"
expected="$(client "psql \"\$DATABASE_URL\" -XAtc \"$facts\"")" || fail "This is not a Koda Cloud database."

# Only Koda Cloud's own tables: a hosted database carries its provider's schemas and roles, which
# would not restore anywhere else.
dump="$work/koda-cloud.dump"
client 'pg_dump "$DATABASE_URL" --format=custom --schema=public --no-owner --no-acl' >"$dump" \
  || fail "pg_dump failed."

docker run -d --name "$check" --network none -e POSTGRES_HOST_AUTH_METHOD=trust "postgres:$major" >/dev/null
# Over TCP, because the image first starts a server for its own setup that listens on none.
ready=
for _ in $(seq 60); do
  if docker exec "$check" pg_isready -q -h 127.0.0.1 -U postgres; then ready=1; break; fi
  sleep 1
done
[ -n "$ready" ] || fail "The throwaway database did not start."

docker exec -i "$check" pg_restore -U postgres -d postgres --schema=public --no-owner --no-acl \
  --single-transaction --exit-on-error <"$dump" || fail "The dump does not restore."

restored() { docker exec "$check" psql -U postgres -XAtc "$1"; }
found="$(restored "$facts")"
[ "$found" = "$expected" ] || fail "The restored copy differs: $found (tables|schema version), expected $expected."
# A database that has lost its accounts must not push the good copies out.
[ "$(restored 'SELECT count(*) FROM public.accounts')" -gt 0 ] || fail "The database has no accounts. Nothing was saved."
rows="$(restored "SELECT sum((xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM public.%I', tablename), false, true, '')))[1]::text::bigint) FROM pg_tables WHERE schemaname = 'public'")"

mkdir -p "$OUT_DIR"
file="$OUT_DIR/koda-cloud-$(date -u +%Y-%m-%dT%H-%M-%SZ).dump.age"
age -r "$RECIPIENT" -o "$file" "$dump"

summary="PostgreSQL $major, ${found%|*} tables, $rows rows, $(wc -c <"$file" | tr -d ' ') bytes. Restored and checked before it was encrypted."
echo "$file"
echo "$summary"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  { echo "file=$file"; echo "summary=$summary"; } >>"$GITHUB_OUTPUT"
fi
