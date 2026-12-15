#!/usr/bin/env bash
# Install or update fleet (rex-fleet): clone the source, check out a release, build and install it.
# Everything lives in main(), called on the last line, so a truncated `curl | bash` runs nothing.
set -euo pipefail

main() {
  case "${1:-}" in
    -h|--help)
      cat <<'USAGE'
Install or update fleet (rex-fleet): clone the source, check out a release, build and install it.
Idempotent: re-running updates the checkout and rebuilds.
  bash install.sh              # latest release tag (or the default branch if there are none)
  REF=v0.1.0 bash install.sh   # a specific tag/branch/commit
  NO_BUILD=1 bash install.sh   # clone/update only; print the build commands
Env: SRC_DIR (default ~/.local/share/rex-fleet-src), PREFIX (default ~/.local; fleet goes in $PREFIX/bin),
     REPO_URL (default the GitHub repo), REF, NO_BUILD.
USAGE
      return 0 ;;
  esac

  local REPO_URL="${REPO_URL:-https://github.com/andrew-bierman/rex-fleet}"
  local SRC_DIR="${SRC_DIR:-$HOME/.local/share/rex-fleet-src}"
  local PREFIX="${PREFIX:-$HOME/.local}"
  export PREFIX
  local built=""

  command -v git >/dev/null || { echo "git is required" >&2; exit 1; }
  command -v rex >/dev/null || echo "warning: rex not found on PATH (needed at runtime; see README)" >&2

  if [ -d "$SRC_DIR/.git" ]; then
    # SRC_DIR is installer-owned; refuse to build over local edits rather than discard them.
    if [ -n "$(git -C "$SRC_DIR" status --porcelain --untracked-files=no)" ]; then
      echo "error: $SRC_DIR has local changes; commit or discard them (or set SRC_DIR elsewhere)" >&2
      exit 1
    fi
    git -C "$SRC_DIR" fetch -q --tags --prune origin
  else
    mkdir -p "$(dirname "$SRC_DIR")"
    git clone -q "$REPO_URL" "$SRC_DIR"
  fi

  if [ -z "${REF:-}" ]; then
    REF="$(git -C "$SRC_DIR" -c versionsort.suffix=- tag --list 'v*' --sort=-v:refname | head -n1)"
    # The published v0.2.0 points to Cargo 0.1.0. Use the CI-verified
    # replacement only for that exact tag, preserving explicit rollback.
    if [ "$REF" = v0.2.0 ] &&
       [ "$(git -C "$SRC_DIR" rev-parse 'refs/tags/v0.2.0^{commit}')" = 601de099e900436a91db9a06432322e11eb98980 ]; then
      REF=1cb9f034ee204d499aae65b4e118511ced6c3065
    fi
  fi
  if [ -z "$REF" ]; then
    REF="$(git -C "$SRC_DIR" symbolic-ref --short -q refs/remotes/origin/HEAD | sed 's#^origin/##' || true)"
  fi
  [ -n "$REF" ] || { echo "error: cannot determine the default branch of $REPO_URL; set REF=" >&2; exit 1; }
  # A branch name means the remote branch, so re-runs pick up new commits.
  local TARGET="$REF"
  if git -C "$SRC_DIR" rev-parse -q --verify "refs/remotes/origin/$REF" >/dev/null; then
    TARGET="origin/$REF"
  fi
  git -C "$SRC_DIR" -c advice.detachedHead=false checkout -q "$TARGET"
  echo "==> rex-fleet $REF ($(git -C "$SRC_DIR" rev-parse --short HEAD)) in $SRC_DIR"

  if [ -z "${NO_BUILD:-}" ] && command -v mise >/dev/null; then
    echo "==> building (mise run install, PREFIX=$PREFIX)"
    # </dev/null: under `curl | bash` stdin is the script; keep the build from reading it.
    (cd "$SRC_DIR" && mise trust && mise install && mise run install) </dev/null
    built=1
  else
    echo "==> Next, to build and install fleet into $PREFIX/bin:"
    echo "    cd $SRC_DIR && mise trust && mise install && PREFIX=$PREFIX mise run install"
    [ -n "${NO_BUILD:-}" ] || echo "    (mise is not on PATH; install it from https://mise.jdx.dev)"
  fi

  case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "warning: $PREFIX/bin is not on your PATH" >&2 ;;
  esac

  if [ -n "$built" ] && [ -x "$PREFIX/bin/fleet" ]; then
    "$PREFIX/bin/fleet" --help >/dev/null && echo "==> fleet --help ok ($PREFIX/bin/fleet)"
  fi
}

main "$@"
