# Reference

## Roll back to a known-good release

From the authenticated launcher clone, set `PILOT_ROLLBACK_TAG` and `PILOT_ROLLBACK_COMMIT` to the approved tag and its full commit SHA. Reuse the same disposable source checkout (`PILOT_SRC`) and absolute install prefix (`PILOT_PREFIX`) from the candidate install. Review the approved revision's `mise.toml` and its build and scratch paths before reinstalling.

```sh
(
  set -eu
  case "${PILOT_SRC:-}" in
    /*) ;;
    *) printf '%s\n' 'PILOT_SRC must be an absolute source checkout path.' >&2; exit 1 ;;
  esac
  case "${PILOT_PREFIX:-}" in
    /*) ;;
    *) printf '%s\n' 'PILOT_PREFIX must be an absolute install prefix.' >&2; exit 1 ;;
  esac
  command -v mise >/dev/null
  tag_ref="refs/tags/$PILOT_ROLLBACK_TAG"
  git -C "$PILOT_SRC" fetch --tags origin
  commit="$(git -C "$PILOT_SRC" rev-parse "$tag_ref^{commit}")"
  test "$commit" = "$PILOT_ROLLBACK_COMMIT"

  version="${PILOT_ROLLBACK_TAG#v}"
  manifest_version="$(git -C "$PILOT_SRC" show "$commit:Cargo.toml" |
    awk -F '"' '/^\[package\]$/ { package = 1; next }
      /^\[/ { package = 0 }
      package && /^version[[:space:]]*=/ { print $2; exit }')"
  if [ "$manifest_version" != "$version" ]; then
    printf 'Rollback tag %s expects package version %s, found %s.\n' \
      "$PILOT_ROLLBACK_TAG" "$version" "${manifest_version:-<missing>}" >&2
    exit 1
  fi

  env -u REPO_URL -u NO_BUILD REF="$tag_ref" SRC_DIR="$PILOT_SRC" PREFIX="$PILOT_PREFIX" \
    MISE_JOBS=3 CARGO_BUILD_JOBS=3 nice -n 10 bash install.sh

  test "$(git -C "$PILOT_SRC" rev-parse HEAD)" = "$commit"
  binary_version="$("$PILOT_PREFIX/bin/fleet" --version)"
  test "$binary_version" = "fleet $version"
  printf 'Restored %s (%s), %s\n' "$PILOT_ROLLBACK_TAG" "$commit" "$binary_version"
)
```

Require the installer's `fleet --help ok` line for that prefix and a passing identity check before running the rollback smoke. Repeat steps 2–4 with `"$PILOT_PREFIX/bin/fleet"`, the same authorized host, a fresh `REX_FLEET_DIR` and a unique `FLEET_SESSION_LABEL`. Capture `rex -S <one-label> ls` before and after the trial to verify cleanup. See [LIMITATIONS.md](LIMITATIONS.md#manual-one-host-trial).

## Commands and flags

Three subcommands: `fleet run [FLAGS] -- COMMAND`, `fleet status [FLAGS]`, and `fleet show <RUN_ID|latest> [FLAGS]`.

### `fleet run`

Several arguments after `--` run exactly as given, with no shell. One string containing spaces runs as `bash -c`. `--dry` shows the exact argv.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--hosts SELECTORS` | every host Rex lists | Comma-separated labels or globs, matched ignoring case. A comma inside braces separates glob alternates (`web-{1,2}`; whitespace around an alternate is ignored). A selector that matches nothing is an error before anything runs. |
| `--timeout DURATION` | `60s` | How long to wait for the command on each host. On expiry the host is `timeout` and its session is killed. Durations are more than zero and at most 7 days. |
| `--check-timeout DURATION` | `5s` | Limit for the one reachability check (`rex hosts check`). `rex` enforces it; if it does not answer, fleet gives up 5 seconds later. |
| `--call-timeout DURATION` | `10s` | Limit for each short rex call (`new`, `capture`, `kill`). |
| `--parallel N` | `8` | Hosts running at once (1 to 256). |
| `--max-output SIZE` | `1MiB` | Most output kept per host, at least `1KiB`. The tail is kept and the record says `truncated`. |
| `--tail LINES` | `10` | Lines of each host's output printed after the table (`0` for none). The full captured output is in the state directory. |
| `--dry` | off | Print the plan and stop. Starts no session and writes no record. |
| `--keep-panes` | off | Leave finished hosts' sessions open and list them. A command that has not finished (timed out, or its wait failed) is still killed, and Ctrl-C always kills what is still running. |
| `-y`, `--yes` | off | Skip the confirmation. Required when stdin is not a terminal. |
| `--allow-secret-args` | off | Run a command that looks like it carries a secret. Without it such a command is refused (exit 64). Flagged arguments are redacted in the records either way. |

Durations look like `30s`, `2m`. Sizes look like `64KiB`, `1MiB`.

Long output: redirect it to a file on the host and read the file later.

```sh
fleet run --yes -- bash -c 'journalctl -u tailscaled --since -1h > ~/ts.log; wc -l ~/ts.log'
```

Do not put secrets on the command line. Arguments are visible in `ps` on the host, and those not recognised as secrets are saved in the run records. A command that looks like it carries a secret is flagged by `--dry` and refused on a real run unless you pass `--allow-secret-args`. Even then the flagged arguments are written as `<redacted>` in the records.

### `fleet status`

Lists recent recorded runs from `$REX_FLEET_DIR/runs/YYYY-MM-DD.jsonl` newest-first, read-only (tolerates truncated/malformed lines and incomplete runs).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--limit N` | `20` | Most recent runs to list (1 to 1000). |
| `--json` | off | Emit a single JSON object (`state_dir`, `runs`) on stdout. |

### `fleet show`

Inspects one recorded run (`fleet show <RUN_ID|latest>`) and reads back captured output files under `$REX_FLEET_DIR/out/`. Accepts `latest`, an exact case-insensitive run ID, or a unique case-insensitive prefix.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--host HOST` | all hosts | Show only the named host (case-insensitive). |
| `--tail LINES` | `20` | Lines of each host's captured output to print (`0` for none). Conflicts with `--full`. |
| `--full` | off | Print each host's full captured output instead of a tail. Conflicts with `--tail`. |
| `--json` | off | Emit a single JSON object with run metadata, host events, and captured output on stdout. |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every host that ran finished `ok`. |
| 1 | At least one host `failed` (the command exited nonzero, or a transport error, a closed block, a server cap). |
| 2 | At least one host was `unreachable`, `timeout` or `skipped` (a selected host that never ran is not success). Wins over 1. |
| 64 | Usage error or safety refusal: empty command, no `--yes` without a terminal (when there is a reachable host to run on), a selector matching nothing, no hosts, every host skipped. Nothing ran. |
| 70 | Internal error, for example `rex` could not be started or its host list was not understood. |
| 130 | Interrupted by SIGINT, SIGTERM or SIGHUP (a closed terminal or a dropped SSH connection). Sessions were killed and a `run_finish` record says `interrupted`. After a second signal fleet starts the kills, names any session it may leave behind and exits without a `run_finish` record. A signal before any session exists (while reading the host list, checking reachability or asking for confirmation) also exits 130: the `rex` call in flight is killed and nothing is recorded. |

Clap's own usage errors are mapped to 64 too, so 2 always means "a selected host was unreachable, timed out or was skipped".

## Configuration

There is no config file. Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `FLEET_REX_BIN` | `rex` | The rex binary to call. The tests point it at a shim. |
| `REX_FLEET_DIR` | `~/.local/state/rex-fleet/` | State directory for run records and captured output. |
| `FLEET_SESSION_LABEL` | `fleet-<random>-<n>`, one per host | Label given to the sessions fleet creates: a letter or digit, then letters, digits, `.`, `_` or `-`, at most 63 in all. Anything else is refused (exit 64). With an override, fleet cannot tell its own sessions from others by label, so after a `rex new` that did not return cleanly it prints a warning instead of killing a leftover session. |

Each real run appends JSON lines to `$REX_FLEET_DIR/runs/YYYY-MM-DD.jsonl` and saves each host's output under `$REX_FLEET_DIR/out/<run_id>/`. Directories are mode 0700 and files 0600; `runs/`, `out/` and a day file left looser by a restore or copy are tightened the next time they are used. The mode of the state directory itself is left as found. A dry run writes nothing. Fields and the mapping to [rex-ledger](https://github.com/andrew-bierman/rex-ledger) records are in [DESIGN.md](DESIGN.md#records).
