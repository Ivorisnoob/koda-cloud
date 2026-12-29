#!/usr/bin/env bash
# Checks that a backup gives back exactly the database it was made from.
#
# test.sh FILE KEY_FILE SOURCE_URL EMPTY_URL
#
# SOURCE_URL must not have changed since FILE was made. EMPTY_URL is an empty database to fill.
set -euo pipefail
cd "$(dirname "$0")"

file="$1" key="$2" source="$3" empty="$4"
fail() { echo "FAILED: $*" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

age-keygen -o "$work/other.txt" 2>/dev/null
if DATABASE_URL="$empty" ./restore.sh "$file" "$work/other.txt"; then fail "another key opened the backup"; fi

head -c "$(($(wc -c <"$file") - 100))" "$file" >"$work/short.age"
if DATABASE_URL="$empty" ./restore.sh "$work/short.age" "$key"; then fail "a cut-off backup was accepted"; fi

if DATABASE_URL="$source" ./restore.sh "$file" "$key"; then fail "it restored over a database in use"; fi

./restore.sh "$file" "$key"
DATABASE_URL="$empty" ./restore.sh "$file" "$key"

# As text, every table, row, index and constraint. The restrict lines are random in each dump.
text() { pg_dump "$1" --schema=public --no-owner --no-acl | sed '/^\\restrict /d; /^\\unrestrict /d'; }
text "$source" >"$work/source.sql"
text "$empty" >"$work/restored.sql"
grep -q '^COPY public.accounts' "$work/source.sql" || fail "the source has no accounts table"
cmp "$work/source.sql" "$work/restored.sql" || fail "the restored database differs"
echo "The restored database is identical: $(wc -l <"$work/source.sql" | tr -d ' ') lines of SQL."
