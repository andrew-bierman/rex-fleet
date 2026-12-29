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
  bash install.sh              # latest vX.Y.Z release tag (or the default branch if there are none)
  REF=v0.1.0 bash install.sh   # a specific tag/branch/commit
  NO_BUILD=1 bash install.sh   # clone/update only; print the build commands
Env: SRC_DIR (default ~/.local/share/rex-fleet-src), PREFIX (default ~/.local; fleet goes in $PREFIX/bin),
     REPO_URL (default the GitHub repo), REF, NO_BUILD.
Exits non-zero when nothing was installed: no mise on PATH (without NO_BUILD), REF=vX.Y.Z (or the latest
tag) whose Cargo.toml declares another version, REPO_URL differing from the origin of an existing SRC_DIR,
or a build that does not leave the version it built in $PREFIX/bin/fleet.
USAGE
      return 0 ;;
  esac

  local repo_url_set="${REPO_URL:-}"
  local REPO_URL="${REPO_URL:-https://github.com/andrew-bierman/rex-fleet}"
  local SRC_DIR="${SRC_DIR:-$HOME/.local/share/rex-fleet-src}"
  local PREFIX="${PREFIX:-$HOME/.local}"
  # `cd` looks a relative path up in CDPATH, which could build some other directory.
  case "$SRC_DIR" in
    /*) ;;
    *) SRC_DIR="$PWD/$SRC_DIR" ;;
  esac
  # The build runs from SRC_DIR, so a relative PREFIX must be anchored here first.
  case "$PREFIX" in
    /*) ;;
    *) PREFIX="$PWD/$PREFIX" ;;
  esac
  export PREFIX
  local release_tag='^v[0-9]+[.][0-9]+[.][0-9]+$'
  local built="" force=""

  command -v git >/dev/null || { echo "git is required" >&2; exit 1; }
  command -v rex >/dev/null || echo "warning: rex not found on PATH (needed at runtime; see README)" >&2

  if [ -d "$SRC_DIR/.git" ]; then
    # An explicit REPO_URL must not be ignored in favour of the checkout's old origin.
    local origin
    origin="$(git -C "$SRC_DIR" config --get remote.origin.url || true)"
    if [ -n "$repo_url_set" ] && [ "$origin" != "$REPO_URL" ]; then
      echo "error: $SRC_DIR was cloned from ${origin:-<no origin>}, not $REPO_URL; set SRC_DIR elsewhere" >&2
      exit 1
    fi
    # Without an index nothing was ever checked out: a first clone was killed half way. There
    # are no edits to lose, so finish that checkout instead of calling its files changes.
    if [ ! -e "$SRC_DIR/.git/index" ]; then
      rm -f "$SRC_DIR/.git/index.lock"
      force=-f
    # SRC_DIR is installer-owned; refuse to build over local edits rather than discard them.
    elif [ -n "$(git -C "$SRC_DIR" status --porcelain --untracked-files=no)" ]; then
      echo "error: $SRC_DIR has local changes; commit or discard them (or set SRC_DIR elsewhere)" >&2
      exit 1
    fi
    # Explicit forced refspecs: tags yanked upstream are pruned and moved tags follow,
    # instead of lingering or aborting the fetch ("would clobber existing tag").
    git -C "$SRC_DIR" fetch -q --prune --force origin \
      '+refs/heads/*:refs/remotes/origin/*' '+refs/tags/*:refs/tags/*'
    # A fetch never moves origin/HEAD: follow a default branch that was renamed upstream.
    git -C "$SRC_DIR" remote set-head origin -a >/dev/null 2>&1 || true
  else
    mkdir -p "$(dirname "$SRC_DIR")"
    git clone -q "$REPO_URL" "$SRC_DIR"
  fi

  if [ -z "${REF:-}" ]; then
    # Releases are exactly vX.Y.Z: pre-releases (v1.0.0-rc1) and other v* tags are not candidates.
    REF="$(git -C "$SRC_DIR" tag --list 'v*' --sort=-v:refname |
      awk -v re="$release_tag" '!found && $0 ~ re { print; found = 1 }')"
    # The published v0.2.0 points to Cargo 0.1.0. Use the CI-verified
    # replacement commit for that exact tag; the version check below refuses the tag itself.
    if [ "$REF" = v0.2.0 ] &&
       [ "$(git -C "$SRC_DIR" rev-parse 'refs/tags/v0.2.0^{commit}')" = 601de099e900436a91db9a06432322e11eb98980 ]; then
      REF=1cb9f034ee204d499aae65b4e118511ced6c3065
    fi
  fi
  if [ -z "$REF" ]; then
    REF="$(git -C "$SRC_DIR" symbolic-ref --short -q refs/remotes/origin/HEAD | sed 's#^origin/##' || true)"
  fi
  [ -n "$REF" ] || { echo "error: cannot determine the default branch of $REPO_URL; set REF=" >&2; exit 1; }
  # A branch name means the remote branch, so re-runs pick up new commits. A release name
  # means the tag even when a branch shares it: the branch would dodge the version check below.
  local TARGET="$REF" is_release=""
  if [[ "$REF" =~ $release_tag ]] &&
     git -C "$SRC_DIR" rev-parse -q --verify "refs/tags/$REF" >/dev/null; then
    TARGET="refs/tags/$REF"
    is_release=1
  elif git -C "$SRC_DIR" rev-parse -q --verify "refs/remotes/origin/$REF" >/dev/null; then
    TARGET="origin/$REF"
  elif ! git -C "$SRC_DIR" rev-parse -q --verify "refs/tags/$REF" >/dev/null &&
       git -C "$SRC_DIR" rev-parse -q --verify "refs/heads/$REF" >/dev/null; then
    # Only the local branch left by `git clone` has this name now, and it follows nothing.
    echo "error: branch $REF no longer exists in $REPO_URL; set REF= to a branch, tag or commit" >&2
    exit 1
  fi
  # Resolved first: `git checkout docs` would take a REF that is no revision for a path, change
  # nothing and let the old checkout be built under the new name.
  local commit
  commit="$(git -C "$SRC_DIR" rev-parse -q --verify --end-of-options "$TARGET^{commit}")" ||
    { echo "error: REF=$REF is not a tag, branch or commit of $REPO_URL" >&2; exit 1; }
  git -C "$SRC_DIR" checkout -q ${force:+"$force"} --detach "$commit"
  # A release tag must point at the version it names, or `fleet --version` would disagree with it.
  local declared=""
  if [ -f "$SRC_DIR/Cargo.toml" ]; then
    declared="$(awk -F'"' '/^\[/ { package = ($0 ~ /^\[package\]/) }
      package && /^version[[:space:]]*=/ { print $2; exit }' "$SRC_DIR/Cargo.toml")"
  fi
  if [ -n "$is_release" ]; then
    if [ "v$declared" != "$REF" ]; then
      echo "error: tag $REF declares Cargo version ${declared:-<missing>}; refusing to install a mislabelled release (set REF= to a commit to override)" >&2
      exit 1
    fi
  fi
  echo "==> rex-fleet $REF ($(git -C "$SRC_DIR" rev-parse --short HEAD)) in $SRC_DIR"

  if [ -z "${NO_BUILD:-}" ] && command -v mise >/dev/null; then
    echo "==> building (mise run install, PREFIX=$PREFIX)"
    # </dev/null: under `curl | bash` stdin is the script; keep the build from reading it.
    (cd "$SRC_DIR" && mise trust && mise install && mise run install) </dev/null
    built=1
  else
    echo "==> Next, to build and install fleet into $PREFIX/bin:"
    printf '    cd %q && mise trust && mise install && PREFIX=%q mise run install\n' "$SRC_DIR" "$PREFIX"
    if [ -z "${NO_BUILD:-}" ]; then
      echo "error: mise is not on PATH, so nothing was built; install it from https://mise.jdx.dev and re-run" >&2
      exit 1
    fi
  fi

  case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "warning: $PREFIX/bin is not on your PATH" >&2 ;;
  esac

  if [ -n "$built" ]; then
    [ -x "$PREFIX/bin/fleet" ] || { echo "error: the build did not install an executable $PREFIX/bin/fleet" >&2; exit 1; }
    "$PREFIX/bin/fleet" --help >/dev/null || { echo "error: $PREFIX/bin/fleet --help failed" >&2; exit 1; }
    # An older fleet already in PREFIX would pass --help even if this build installed nothing.
    local installed
    installed="$("$PREFIX/bin/fleet" --version)" || installed=""
    [ "$installed" = "fleet $declared" ] || { echo "error: $PREFIX/bin/fleet reports '$installed', not the version just built (fleet $declared)" >&2; exit 1; }
    echo "==> fleet --help ok ($PREFIX/bin/fleet)"
  fi
}

main "$@"
