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

Four commands: `fleet run` runs something, [`fleet status` and `fleet show`](#past-runs) read past runs back, and [`fleet health`](#host-health) sums them up per host.

`fleet run [FLAGS] -- COMMAND`. Several arguments after `--` run exactly as given, with no shell. One string containing spaces runs as `bash -c`. `--dry` shows the exact argv.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--hosts SELECTORS` | every host Rex lists | Comma-separated labels or globs, matched ignoring case. A comma inside braces separates glob alternates (`web-{1,2}`; whitespace around an alternate is ignored). A selector that matches nothing is an error before anything runs. |
| `--exclude SELECTORS` | none | Leave these hosts out, written like `--hosts` and applied after it. They are not probed, reported or counted, so they do not change the exit code. A selector that matches no host Rex lists is an error, so a typo cannot run the command on the host it was meant to spare. Leaving no host at all is refused (exit 64); with `--dry` it is an empty plan. |
| `--retry RUN` | off | Run only on the hosts that did not finish `ok` in a past run: `failed`, `unreachable`, `timeout`, `skipped` (such as those `--canary` held back), interrupted or without a result. `RUN` is `latest`, a run id or the start of one, as for [`fleet show`](#past-runs). See [Retry a run](#retry-a-run). Cannot be combined with `--skip-recent`, which would leave out the same hosts. |
| `--skip-recent DURATION` | off | Skip a host whose newest result in the last DURATION was `failed`, `unreachable` or `timeout`, whatever the command was. A host that has finished `ok` since then runs again. The skipped host is not probed, so a dead one no longer costs a `--check-timeout`. It is reported as `skipped` with the failure's age and run id, which makes the exit code 2 (64 when no host is left). Results that say nothing about the host do not count: `skipped`, interrupted, or trouble on this machine such as a reachability check that did not run. So a skipped host is tried again once DURATION has passed. The failures come from the [state directory](#configuration) on this machine. |
| `--timeout DURATION` | `60s` | How long to wait for the command on each host. On expiry the host is `timeout` and its session is killed. Durations are more than zero and at most 7 days. |
| `--check-timeout DURATION` | `5s` | Limit for the one reachability check (`rex hosts check`). `rex` enforces it; if it does not answer, fleet gives up 5 seconds later. |
| `--call-timeout DURATION` | `10s` | Limit for each short rex call (`new`, `capture`, `kill`). |
| `--parallel N` | `8` | Hosts running at once (1 to 256). |
| `--canary N` | off | Run on the first N reachable hosts on their own, and go on to the others only when all N finished `ok`. If one did not, the others are never contacted: they are `skipped` (`error_kind: canary_failed`) and the exit code is 2. The first N are in the order Rex lists the hosts, and `--dry` marks them. Unreachable and skipped hosts do not count towards N. With N or fewer reachable hosts it changes nothing. |
| `--max-output SIZE` | `1MiB` | Most output kept per host, at least `1KiB`. The tail is kept and the record says `truncated`. |
| `--tail LINES` | `10` | Lines of each host's output printed after the table (`0` for none). The full captured output is in the state directory. |
| `--dry` | off | Print the plan and stop. Starts no session and writes no record. |
| `--json` | off | Print one JSON document on stdout instead of text: the result, or the plan with `--dry`. See [JSON output](#json-output-of-fleet-run). |
| `--keep-panes` | off | Leave finished hosts' sessions open and list them. A command that has not finished (timed out, or its wait failed) is still killed, and Ctrl-C always kills what is still running. |
| `-y`, `--yes` | off | Skip the confirmation. Required when stdin is not a terminal. |
| `--allow-secret-args` | off | Run a command that looks like it carries a secret. Without it such a command is refused (exit 64). Flagged arguments are redacted in the records either way. |

Durations look like `30s`, `2m`. Sizes look like `64KiB`, `1MiB`.

Long output: redirect it to a file on the host and read the file later.

```sh
fleet run --yes -- bash -c 'journalctl -u tailscaled --since -1h > ~/ts.log; wc -l ~/ts.log'
```

Do not put secrets on the command line. Arguments are visible in `ps` on the host, and those not recognised as secrets are saved in the run records. A command that looks like it carries a secret is flagged by `--dry` and refused on a real run unless you pass `--allow-secret-args`. Even then the flagged arguments are written as `<redacted>` in the records.

### Retry a run

```sh
fleet run --yes --canary 1 -- ./upgrade.sh       # web-1 fails, so the others are held back
fleet run --yes --retry latest -- ./upgrade.sh   # web-1 and the others, not hosts already done
```

- The command is not taken from the past run, whose record may be cut or redacted: type it again, or a corrected one. A line on stderr says which run was picked, how old it is and what it ran, since `latest` is the newest run of any command.
- The hosts of that run are narrowed further by `--hosts` and `--exclude`. The past run is not changed, and `latest` then means the retry, so repeating the same line goes on with whatever is still not `ok`.
- A host that Rex no longer lists is `skipped` (`error_kind: not_listed`), which makes the exit code 2. Leave it out with `--exclude`.
- "Not `ok`" does not mean "did not run": a host that timed out or lost its connection may have run some or all of the command, or still be running it.
- It is refused (exit 64) when no host is left to retry, when the run has no recorded end and may still be going, and when its records do not name all of its hosts.

### JSON output of `fleet run`

```sh
fleet run --yes --json -- uptime | jq -r '.hosts[] | select(.state != "ok") | .host'
```

A run prints `v` (1), `dry` (false), `run_id`, `retry_of` (the run id `--retry` picked, or null), `state_dir`, `exit` (the process's own exit code), `interrupted`, `duration_ms`, `counts`, `hosts` and `kept_sessions` (`host` and `session` of each one left open). Each entry of `hosts` has the [`host_event`](DESIGN.md#records) fields plus `output`, the last `--tail` lines, and `output_omitted_lines`; `fleet show RUN --full --json` has the rest.

With `--dry` it prints `v`, `dry` (true), `cmd`, `wrapped` (true when a script string became `bash -c`), `rex_version`, `timeout_ms`, `check_timeout_ms`, `parallel`, `canary` (null without the flag, or when no host would be held back), `max_output` (bytes), `keep_panes`, `secret_warnings`, `retry_of` and `hosts`: `host`, `action` (`run`, `unreachable` or `skipped`), `canary` (true when it runs first), `error` and `error_kind`. Arguments that look like secrets are `<redacted>` in `cmd`.

The plan is not repeated on stderr unless it is needed: to answer the confirmation, or to see why every host was skipped. Warnings and errors still go to stderr. When fleet refuses to run, fails internally or is interrupted before the run starts, or a second signal ends it, stdout is empty, so check the exit code (64, 70 or 130) before parsing. New fields may appear without a change of `v`. Text is not cleaned for a terminal.

### Past runs

`fleet status` lists recorded runs, newest first. `fleet show [RUN]` prints one run: its command, each host's result and the end of each host's saved output. Both read the [state directory](#configuration) only: Rex is not called, and nothing is written, not even the directory.

`RUN` is `latest` (the default), a run id, or the start of an id that no other run shares, in any case. Ids begin with the time, so runs made close together share their first characters.

| Command | Flag | Default | Meaning |
| --- | --- | --- | --- |
| `status` | `-n`, `--limit N` | `10` | Most runs to list. |
| `show` | `--host HOST` | every host | Only this host. The counts still describe the whole run. |
| `show` | `--tail LINES` | `10` | Lines of each host's saved output to print (`0` for none). |
| `show` | `--full` | off | Print all of the saved output. |
| both | `--json` | off | Print one JSON document instead. |

A run is `unfinished` when it has no `run_finish` record: it is still running, or fleet was killed. Hosts it selected that have no result yet are listed. Lines that are damaged or from a newer fleet are skipped, with a note on stderr.

```sh
fleet show latest --host web-1 --full
fleet status --json | jq '.runs[] | select(.exit != 0) | .run_id'
```

The JSON has `v` (1), `state_dir` and `unreadable_lines`. For each run it has `run_id`, `started_ms`, `finished`, `interrupted`, `exit` and `duration_ms` (null until the run finishes), `counts`, `without_result`, `cmd`, `cmd_trunc`, `user` and `host_machine`; `status` puts the runs in `runs`. `show` adds `results`: the [`host_event`](DESIGN.md#records) fields for each host, plus `output`, `output_omitted_lines` and `output_error`. New fields may appear without a change of `v`. Text in the JSON is as recorded, not cleaned for a terminal.

Both exit 0 when they printed something, whatever the run's own result was, 64 for a run or host that is not there, and 70 when the records cannot be read.

### Host health

`fleet health` shows how each host has been doing over recent runs: its newest result, how many results in a row were not `ok` and since when, the share that were `ok`, the median and 95th percentile time of the `ok` ones, and its last failure with the run to look at. Hosts that are failing come first, longest streak on top. Like `status` and `show` it reads the [state directory](#configuration) only, so it does not say whether a host is up right now.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--since DURATION` | `7d` | How far back to look, at most 365 days. |
| `--hosts SELECTORS` | every host with a result | Only these hosts, written like `--hosts` of `fleet run`. A selector that matches no host with a result in the window is an error (exit 64). |
| `--check` | off | Exit 1 when any listed host's newest result is not `ok`, or when there are no results to judge by. For cron jobs and scripts. |
| `--json` | off | Print one JSON document instead. |

The results that count are the ones `--skip-recent` uses: `skipped`, interrupted runs and trouble on this machine are left out. A command that exits nonzero counts as a failure, whether or not the host is to blame. Times cover every command that was run, so compare them only when the runs are alike. A streak that began before the window is counted from the window's start.

```sh
fleet health --since 24h --check || echo 'a host needs attention'
fleet health --json | jq -r '.hosts[] | select(.failing) | .host'
```

The JSON has `v` (1), `state_dir`, `unreadable_lines`, `since_ms`, `until_ms`, `failing` (how many hosts are) and `hosts`. Each host has `host`, `state` and `last_ms` of its newest result, `failing`, `failing_streak`, `failing_since_ms`, `results`, `counts`, `ok_percent` (rounded down), `ok_p50_ms`, `ok_p95_ms`, `last_ok_ms` and `last_failure` (`state`, `at_ms`, `run_id`, `exit_code`, `error`, `error_kind`). What is not known is null. New fields may appear without a change of `v`.

Without `--check` it exits 0 when it printed something, 64 for a usage error and 70 when the records cannot be read.

### Exit codes

These are the exit codes of `fleet run`.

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
| `FLEET_SESSION_LABEL` | `fleet-<random>-<n>`, one per host (`fleet-<random>-canary-<n>` for a canary) | Label given to the sessions fleet creates: a letter or digit, then letters, digits, `.`, `_` or `-`, at most 63 in all. Anything else is refused (exit 64). With an override, fleet cannot tell its own sessions from others by label, so after a `rex new` that did not return cleanly it prints a warning instead of killing a leftover session. |

Each real run appends JSON lines to `$REX_FLEET_DIR/runs/YYYY-MM-DD.jsonl` and saves each host's output under `$REX_FLEET_DIR/out/<run_id>/`. Directories are mode 0700 and files 0600; `runs/`, `out/` and a day file left looser by a restore or copy are tightened the next time they are used. The mode of the state directory itself is left as found. A dry run writes nothing. Fields and the mapping to [rex-ledger](https://github.com/andrew-bierman/rex-ledger) records are in [DESIGN.md](DESIGN.md#records).
