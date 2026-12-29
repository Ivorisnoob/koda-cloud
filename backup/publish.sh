#!/usr/bin/env bash
# Keeps an encrypted backup as a release of a private repository, then deletes the oldest ones
# past KEEP. Nothing is deleted unless the new copy arrived whole.
#
# publish.sh check             refuses a repository anyone can read
# publish.sh save FILE NOTES   saves FILE and deletes the oldest
#
# GITHUB_REPOSITORY  owner/name of the private repository.
# GH_TOKEN           a token that may write its contents.
# KEEP               how many copies to keep.
set -euo pipefail

fail() { echo "::error::$*" >&2; exit 1; }

case "${KEEP:-}" in '' | *[!0-9]*) fail "keep must be a number." ;; esac
[ "$KEEP" -ge 1 ] || fail "keep must be at least 1."

[ "$(gh api "repos/$GITHUB_REPOSITORY" --jq .private)" = true ] \
  || fail "$GITHUB_REPOSITORY is not private. Backups are only kept in a private repository."
[ "${1:-}" != check ] || exit 0

file="$2" notes="$3"
name="$(basename "$file")"
tag="backup-${name#koda-cloud-}"
tag="${tag%.dump.age}"

gh release create "$tag" "$file" --repo "$GITHUB_REPOSITORY" --title "$tag" --notes "$notes"

sum="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
stored="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" --jq '.assets[0].digest')"
[ "$stored" = "$sum" ] || fail "The saved copy is not the one that was made."
echo "Saved $tag."

gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
  --jq '.[].tag_name | select(startswith("backup-"))' | sort -r | tail -n "+$((KEEP + 1))" |
  while read -r old; do
    gh release delete "$old" --repo "$GITHUB_REPOSITORY" --yes --cleanup-tag
    echo "Deleted $old."
  done
