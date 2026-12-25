#!/usr/bin/env bash
# Refresh third_party/threatdefence from a pinned commit.
#   tools/sync_threatdefence.sh <local-clone> [commit]
# Review the diff before committing: this is third-party content.
set -euo pipefail
src=${1:?usage: $0 <local-clone> [commit]}
rev=$(git -C "$src" rev-parse "${2:-HEAD}^{commit}")
root=$(cd "$(dirname "$0")/.." && pwd)
dst="$root/third_party/threatdefence"
tmp=$(mktemp -d "$root/third_party/.sync.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
git -C "$src" archive "$rev" LICENSE frameworks/artex behaviors general waf decoys feeds/by-framework/artex | tar -x -C "$tmp"
printf 'Source: https://github.com/ThreatDefence/agentic-attack-detections\nCommit: %s\nLicense: MIT (see LICENSE)\nSubset: frameworks/artex, behaviors, general, waf, decoys, feeds/by-framework/artex\nFiles are unmodified.\n' "$rev" > "$tmp/SOURCE.txt"
rm -rf "$dst"
mv "$tmp" "$dst"
trap - EXIT
chmod 755 "$dst"
echo "ok: $rev"
