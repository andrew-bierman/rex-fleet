#!/usr/bin/env bash
# Tests install.sh against a throwaway local repo. Never builds Rust, never touches the real HOME or PATH install.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export TMPDIR="${TMPDIR:-$HOME/.cache/rex-fleet/tmp}"
mkdir -p "$TMPDIR"
W="$(mktemp -d "$TMPDIR/install-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fail() { echo "install.sh test: $*" >&2; exit 1; }

# Demo upstream: one tagged release, then a newer commit on main.
UP="$W/upstream"
git init -q -b main "$UP"
git -C "$UP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m one
git -C "$UP" tag v0.1.0
git -C "$UP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m two

run() { HOME="$W/home" SRC_DIR="$W/src" PREFIX="$W/prefix" REPO_URL="$UP" NO_BUILD=1 PATH="/usr/bin:/bin:$PATH" bash "$ROOT/install.sh" 2>&1; }
mkdir -p "$W/home"

bash "$ROOT/install.sh" --help | grep -q 'NO_BUILD' || fail "--help missing"

# Fresh clone lands on the latest tag, twice (idempotent).
for _ in 1 2; do
  out="$(run)"
  [ "$(git -C "$W/src" describe --tags --exact-match HEAD)" = "v0.1.0" ] || fail "did not check out latest tag"
done
echo "$out" | grep -q "mise trust && mise install" || fail "missing build instructions"
echo "$out" | grep -q "$W/prefix/bin is not on your PATH" || fail "missing PATH warning"
[ ! -e "$W/prefix" ] || fail "NO_BUILD created the prefix"

# A newer tag is picked up on update.
git -C "$UP" tag v0.2.0
run >/dev/null
[ "$(git -C "$W/src" describe --tags --exact-match HEAD)" = "v0.2.0" ] || fail "update did not move to v0.2.0"

# REF pins, and a branch REF follows new upstream commits.
REF=v0.1.0 run >/dev/null
[ "$(git -C "$W/src" describe --tags --exact-match HEAD)" = "v0.1.0" ] || fail "REF pin ignored"
REF=main run >/dev/null
git -C "$UP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m three
REF=main run >/dev/null
[ "$(git -C "$W/src" rev-parse HEAD)" = "$(git -C "$UP" rev-parse main)" ] || fail "branch REF did not follow upstream"

# No tags: falls back to the default branch.
UP2="$W/untagged"
git init -q -b main "$UP2"
git -C "$UP2" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m one
HOME="$W/home" SRC_DIR="$W/src2" PREFIX="$W/prefix" REPO_URL="$UP2" NO_BUILD=1 bash "$ROOT/install.sh" >/dev/null 2>&1
[ "$(git -C "$W/src2" rev-parse HEAD)" = "$(git -C "$UP2" rev-parse main)" ] || fail "default-branch fallback"

# Piped into bash (the curl | bash shape): runs fully, and --help works.
rm -rf "$W/src3"
out="$(HOME="$W/home" SRC_DIR="$W/src3" PREFIX="$W/prefix" REPO_URL="$UP" NO_BUILD=1 bash < "$ROOT/install.sh" 2>&1)"
[ "$(git -C "$W/src3" describe --tags --exact-match HEAD)" = "v0.2.0" ] || fail "piped install did not finish"
bash -s -- --help < "$ROOT/install.sh" | grep -q 'NO_BUILD' || fail "piped --help"

# Dirty source checkout: fail clearly, keep the edit.
git -C "$UP" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m four
printf 'local edit\n' > "$W/src3/tracked.txt"
git -C "$W/src3" -c user.name=t -c user.email=t@example.com add tracked.txt
if out="$(HOME="$W/home" SRC_DIR="$W/src3" PREFIX="$W/prefix" REPO_URL="$UP" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"; then fail "dirty checkout was not refused"; fi
echo "$out" | grep -q "local changes" || fail "dirty checkout message"
grep -q 'local edit' "$W/src3/tracked.txt" || fail "dirty edit was destroyed"

# NO_BUILD with a pre-existing fleet binary must not print a smoke-check "ok".
mkdir -p "$W/prefix/bin"
printf '#!/bin/sh\nexit 0\n' > "$W/prefix/bin/fleet"; chmod +x "$W/prefix/bin/fleet"
out="$(run)"
echo "$out" | grep -q 'fleet --help ok' && fail "false ok after NO_BUILD"

echo "INSTALL_SH_OK"
