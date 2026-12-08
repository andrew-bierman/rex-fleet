#!/usr/bin/env bash
# Install or update fleet (rex-fleet): clone the source, check out a release, build and install it.
# Idempotent: re-running updates the checkout and rebuilds.
#   bash install.sh              # latest release tag (or the default branch if there are none)
#   REF=v0.1.0 bash install.sh   # a specific tag/branch/commit
#   NO_BUILD=1 bash install.sh   # clone/update only; print the build commands
# Env: SRC_DIR (default ~/.local/share/rex-fleet-src), PREFIX (default ~/.local; fleet goes in $PREFIX/bin),
#      REPO_URL (default the GitHub repo), REF, NO_BUILD.
set -euo pipefail

case "${1:-}" in
  -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
esac

REPO_URL="${REPO_URL:-https://github.com/andrew-bierman/rex-fleet}"
SRC_DIR="${SRC_DIR:-$HOME/.local/share/rex-fleet-src}"
PREFIX="${PREFIX:-$HOME/.local}"
export PREFIX

command -v git >/dev/null || { echo "git is required" >&2; exit 1; }
command -v rex >/dev/null || echo "warning: rex not found on PATH (needed at runtime; see README)" >&2

if [ -d "$SRC_DIR/.git" ]; then
  git -C "$SRC_DIR" fetch -q --tags --prune origin
else
  mkdir -p "$(dirname "$SRC_DIR")"
  git clone -q "$REPO_URL" "$SRC_DIR"
fi

REF="${REF:-$(git -C "$SRC_DIR" -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname | head -n1)}"
[ -n "$REF" ] || REF="$(git -C "$SRC_DIR" symbolic-ref --short -q refs/remotes/origin/HEAD | sed 's#^origin/##')"
# A branch name means the remote branch, so re-runs pick up new commits.
if git -C "$SRC_DIR" rev-parse -q --verify "refs/remotes/origin/$REF" >/dev/null; then
  TARGET="origin/$REF"
else
  TARGET="$REF"
fi
git -C "$SRC_DIR" -c advice.detachedHead=false checkout -q "$TARGET"
echo "==> rex-fleet $REF ($(git -C "$SRC_DIR" rev-parse --short HEAD)) in $SRC_DIR"

if [ -z "${NO_BUILD:-}" ] && command -v mise >/dev/null; then
  echo "==> building (mise run install, PREFIX=$PREFIX)"
  (cd "$SRC_DIR" && mise trust && mise install && mise run install)
else
  echo "==> Next, to build and install fleet into $PREFIX/bin:"
  echo "    cd $SRC_DIR && mise trust && mise install && PREFIX=$PREFIX mise run install"
  [ -n "${NO_BUILD:-}" ] || echo "    (mise is not on PATH; install it from https://mise.jdx.dev)"
fi

case ":$PATH:" in
  *":$PREFIX/bin:"*) ;;
  *) echo "warning: $PREFIX/bin is not on your PATH" >&2 ;;
esac

if [ -x "$PREFIX/bin/fleet" ]; then
  "$PREFIX/bin/fleet" --help >/dev/null && echo "==> fleet --help ok ($PREFIX/bin/fleet)"
fi
