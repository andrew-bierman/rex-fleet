#!/usr/bin/env bash
# Tests install.sh against a throwaway local repo. Never builds Rust, never touches the real HOME or PATH install.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export TMPDIR="${TMPDIR:-$HOME/.cache/rex-fleet/tmp}"
mkdir -p "$TMPDIR"
W="$(mktemp -d "$TMPDIR/install-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT
fail() { echo "install.sh test: $*" >&2; exit 1; }

# release REPO VERSION: commit a Cargo.toml declaring VERSION (a release tag must match it).
release() {
  printf '[package]\nname = "demo"\nversion = "%s"\n' "$2" > "$1/Cargo.toml"
  git -C "$1" add Cargo.toml
  git -C "$1" -c user.name=t -c user.email=t@example.com commit -q -m "version $2"
}

# Demo upstream: one tagged release, then a newer commit on main.
UP="$W/upstream"
git init -q -b main "$UP"
release "$UP" 0.1.0
git -C "$UP" tag v0.1.0
release "$UP" 0.2.0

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

# A REF that is only a path in the checkout is refused, not taken as "nothing to change".
if out="$(REF=Cargo.toml run)"; then fail "a REF that is a path was accepted: $out"; fi
echo "$out" | grep -q "REF=Cargo.toml is not a tag, branch or commit" || fail "path REF message: $out"

# A first clone killed during its checkout (files and a lock, but no index) is finished by a re-run.
HOME="$W/home" git clone -q "$UP" "$W/killed"
rm "$W/killed/.git/index"
: > "$W/killed/.git/index.lock"
printf 'half' > "$W/killed/Cargo.toml"
out="$(HOME="$W/home" SRC_DIR="$W/killed" PREFIX="$W/prefix" REPO_URL="$UP" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)" ||
  fail "a killed clone blocked the retry: $out"
[ "$(git -C "$W/killed" describe --tags --exact-match HEAD)" = "v0.2.0" ] || fail "killed clone: wrong checkout"
[ -z "$(git -C "$W/killed" status --porcelain)" ] || fail "killed clone: checkout is not clean"

# No tags: falls back to the default branch.
UP2="$W/untagged"
git init -q -b main "$UP2"
git -C "$UP2" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m one
HOME="$W/home" SRC_DIR="$W/src2" PREFIX="$W/prefix" REPO_URL="$UP2" NO_BUILD=1 bash "$ROOT/install.sh" >/dev/null 2>&1
[ "$(git -C "$W/src2" rev-parse HEAD)" = "$(git -C "$UP2" rev-parse main)" ] || fail "default-branch fallback"

# A default branch renamed upstream is followed; the stale local `main` is never installed.
git -C "$UP2" branch -m main trunk
git -C "$UP2" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m two
HOME="$W/home" SRC_DIR="$W/src2" PREFIX="$W/prefix" REPO_URL="$UP2" NO_BUILD=1 bash "$ROOT/install.sh" >/dev/null 2>&1 || fail "renamed default branch broke the update"
[ "$(git -C "$W/src2" rev-parse HEAD)" = "$(git -C "$UP2" rev-parse trunk)" ] || fail "renamed default branch was not followed"
if out="$(HOME="$W/home" SRC_DIR="$W/src2" PREFIX="$W/prefix" REPO_URL="$UP2" REF=main NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"; then fail "a branch deleted upstream was installed from the stale local copy"; fi
echo "$out" | grep -q "branch main no longer exists" || fail "deleted branch message: $out"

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

# Only strict vX.Y.Z tags are releases, on a fresh clone and on update.
UP3="$W/releases"
git init -q -b main "$UP3"
release "$UP3" 0.4.0
git -C "$UP3" tag v0.4.0
release "$UP3" 0.5.0-rc1
git -C "$UP3" tag v0.5.0-rc1
git -C "$UP3" tag vendor-import
git -C "$UP3" tag v9
run3() { HOME="$W/home" SRC_DIR="$W/src4" PREFIX="$W/prefix" REPO_URL="$UP3" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1; }
head3() { git -C "$W/src4" rev-parse HEAD; }
for _ in 1 2; do
  run3 >/dev/null
  [ "$(head3)" = "$(git -C "$UP3" rev-parse 'v0.4.0^{commit}')" ] || fail "pre-release or non-version tag was selected"
done
release "$UP3" 0.5.0
git -C "$UP3" tag v0.5.0
run3 >/dev/null
[ "$(head3)" = "$(git -C "$UP3" rev-parse 'v0.5.0^{commit}')" ] || fail "update did not move to v0.5.0"

# A release yanked upstream is no longer selected.
git -C "$UP3" tag -d v0.5.0 >/dev/null
run3 >/dev/null
[ "$(head3)" = "$(git -C "$UP3" rev-parse 'v0.4.0^{commit}')" ] || fail "yanked tag was still selected"
[ -z "$(git -C "$W/src4" tag --list v0.5.0)" ] || fail "yanked tag was not pruned"

# A tag moved upstream does not break the update, and HEAD follows it.
release "$UP3" 0.4.0
git -C "$UP3" tag -f v0.4.0 >/dev/null
out="$(run3)" || fail "moved tag broke the update: $out"
[ "$(head3)" = "$(git -C "$UP3" rev-parse main)" ] || fail "HEAD did not follow the moved tag"

# A release tag whose Cargo.toml declares another version is refused, selected or pinned.
release "$UP3" 0.6.0
git -C "$UP3" tag v0.7.0
if out="$(run3)"; then fail "mislabelled release tag was installed"; fi
echo "$out" | grep -q "tag v0.7.0 declares Cargo version 0.6.0" || fail "mislabelled tag message: $out"
if out="$(REF=v0.7.0 run3)"; then fail "pinned mislabelled release tag was installed"; fi
REF="$(git -C "$UP3" rev-parse main)" run3 >/dev/null || fail "commit REF was refused"
git -C "$UP3" tag -d v0.7.0 >/dev/null

# A branch named like a release does not take the tag's place, selected or pinned: its tip
# would be installed under the release's name without the version check.
git -C "$UP3" branch v0.4.0 main
for ref in "" v0.4.0; do
  out="$(REF="$ref" run3)" || fail "release tag shadowed by a branch broke the install: $out"
  [ "$(head3)" = "$(git -C "$UP3" rev-parse 'refs/tags/v0.4.0^{commit}')" ] || fail "a branch named v0.4.0 was installed instead of the tag (REF='$ref')"
done
git -C "$UP3" branch -D v0.4.0 >/dev/null

# A relative PREFIX is anchored to the caller's directory, not to SRC_DIR where the build runs.
mkdir -p "$W/cwd"
out="$(cd "$W/cwd" && HOME="$W/home" SRC_DIR="$W/src4" PREFIX=local REPO_URL="$UP3" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"
echo "$out" | grep -q "PREFIX=$W/cwd/local mise run install" || fail "relative PREFIX was not made absolute: $out"

# A relative SRC_DIR is anchored too, so CDPATH cannot send the build to another directory.
mkdir -p "$W/cdpath/rel-src"
src_out="$(cd "$W/cwd" && CDPATH="$W/cdpath" HOME="$W/home" SRC_DIR=rel-src PREFIX="$W/prefix" REPO_URL="$UP3" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"
echo "$src_out" | grep -q "cd $W/cwd/rel-src && mise trust" || fail "relative SRC_DIR was not made absolute: $src_out"

# Builds use a stand-in mise (never the real one): it either installs a stub fleet or does nothing.
mkdir -p "$W/fakebin"
cat > "$W/fakebin/mise" <<'MISE'
#!/usr/bin/env bash
set -euo pipefail
[ "$*" = "run install" ] && [ -z "${FAKE_MISE_INSTALLS_NOTHING:-}" ] || exit 0
mkdir -p "$PREFIX/bin"
printf '#!/bin/sh\necho "fleet %s"\n' "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)" > "$PREFIX/bin/fleet"
chmod +x "$PREFIX/bin/fleet"
MISE
chmod +x "$W/fakebin/mise"
build() { HOME="$W/home" SRC_DIR="$W/src4" REPO_URL="$UP3" PATH="$W/fakebin:$PATH" bash "$ROOT/install.sh" 2>&1; }
out="$(cd "$W/cwd" && PREFIX=local build)" || fail "relative PREFIX build failed: $out"
[ -x "$W/cwd/local/bin/fleet" ] || fail "relative PREFIX did not install into the caller's directory"
[ ! -e "$W/src4/local" ] || fail "relative PREFIX installed into SRC_DIR"
echo "$out" | grep -q "fleet --help ok ($W/cwd/local/bin/fleet)" || fail "missing smoke check: $out"

# A build that installs no fleet binary fails instead of exiting 0.
if out="$(PREFIX="$W/empty-prefix" FAKE_MISE_INSTALLS_NOTHING=1 build)"; then fail "build without a binary exited 0"; fi
echo "$out" | grep -q "did not install an executable $W/empty-prefix/bin/fleet" || fail "missing-binary message: $out"

# An older fleet left in PREFIX does not hide a build that installed nothing.
mkdir -p "$W/stale-prefix/bin"
printf '#!/bin/sh\necho "fleet 0.0.1"\n' > "$W/stale-prefix/bin/fleet"; chmod +x "$W/stale-prefix/bin/fleet"
if out="$(PREFIX="$W/stale-prefix" FAKE_MISE_INSTALLS_NOTHING=1 build)"; then fail "stale binary passed as the new build"; fi
echo "$out" | grep -q "reports 'fleet 0.0.1', not the version just built" || fail "stale-binary message: $out"

# A different REPO_URL is refused instead of silently installing from the old origin.
before="$(head3)"
if out="$(HOME="$W/home" SRC_DIR="$W/src4" PREFIX="$W/prefix" REPO_URL="$UP" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"; then fail "changed REPO_URL was ignored"; fi
echo "$out" | grep -q "was cloned from $UP3, not $UP" || fail "changed REPO_URL message: $out"
[ "$(head3)" = "$before" ] || fail "changed REPO_URL moved the checkout"

# The printed build command survives being pasted when paths contain spaces.
out="$(HOME="$W/home" SRC_DIR="$W/src sp" PREFIX="$W/pre fix" REPO_URL="$UP3" NO_BUILD=1 bash "$ROOT/install.sh" 2>&1)"
(eval "$(echo "$out" | sed -n 's/^    \(cd .*\) && mise trust.*/\1/p')" && [ "$PWD" = "$W/src sp" ]) || fail "unquoted SRC_DIR: $out"

# No mise and no NO_BUILD: keep the hint, but exit non-zero because nothing was built.
mkdir -p "$W/nomise"
tools_ok=1
for tool in git dirname mkdir sed awk cat; do
  tool_path="$(command -v "$tool")" && [ -x "$tool_path" ] && ln -s "$tool_path" "$W/nomise/$tool" || tools_ok=""
done
if [ -n "$tools_ok" ] && ! PATH="$W/nomise" command -v mise >/dev/null; then
  bash_path="$(command -v bash)"
  if out="$(HOME="$W/home" SRC_DIR="$W/src4" PREFIX="$W/prefix" REPO_URL="$UP3" PATH="$W/nomise" "$bash_path" "$ROOT/install.sh" 2>&1)"; then
    fail "missing mise exited 0"
  fi
  echo "$out" | grep -q "mise is not on PATH" || fail "missing mise message: $out"
  echo "$out" | grep -q "mise trust && mise install" || fail "missing mise dropped the build instructions: $out"
else
  echo "install.sh test: skipped the missing-mise case (could not build a PATH without mise)" >&2
fi

echo "INSTALL_SH_OK"
