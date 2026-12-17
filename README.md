# rex-fleet

`fleet run -- COMMAND` runs one command on your Rex hosts at once and reports `ok`, `failed`, `unreachable`, `timeout` or `skipped` for each.

The installer skips the misversioned v0.2.0 release (Cargo 0.1.0) by default. While that exact tag is newest, it selects [the verified build](https://github.com/andrew-bierman/rex-fleet/commit/1cb9f034ee204d499aae65b4e118511ced6c3065). Explicit `REF` pins still take precedence.

## Why

You have several machines running Rex and no way to ask "run this on all of them and tell me what happened". Hosts sleep, drop off the tailnet or fail, so partial failure is normal. `fleet` treats it that way: a dead host never stalls the run, every host gets one result, and the Rex sessions it creates are killed afterwards.

## Install

[Grok Bot Rex onboarding](docs/grok-bot-rex.md) covers the bot's local CLI setup, one-host pilot, and withdrawal.

You need:

- `Rex 1.0.1+` (API revision `>= 31`; Amber's CLI requires Rex API revision `>= 18`) on `PATH`, and `bash` on every target host. `rex --version` does not exist; check with `rex whoami --json` (see `rex_version` and `api_revision`).
- At least one host in `rex hosts list`. With none, `fleet` has nothing to run on.
- [mise](https://mise.jdx.dev), which installs the pinned Rust toolchain (1.96.1).

### With Amber (recommended)

Install with [Amber](https://github.com/rawnly/amber):

```sh
amber install andrew-bierman/rex-fleet
```

Add `rex-fleet` to your `~/.config/rex/init.lua` (specify `main = "rex_fleet"` and the `build` command to install `fleet` into `$AMBER_PREFIX/bin`):

```lua
local amber = dofile(os.getenv("HOME") .. "/.local/share/rex/amber/amber.lua")

amber.setup({
  plugins = {
    {
      "andrew-bierman/rex-fleet",
      main = "rex_fleet",
      version = "^0.2.1",
      build = 'cargo build --locked --release --bin fleet && mkdir -p "$AMBER_PREFIX/bin" && install -m 755 "${CARGO_TARGET_DIR:-target}/release/fleet" "$AMBER_PREFIX/bin/fleet"',
    },
  },
})
```

If you installed Amber with Homebrew, replace the `dofile` path with the path printed by `brew info amber-rex` (for example `/opt/homebrew/opt/amber-rex/libexec/amber.lua`). If your `init.lua` already loads `amber` earlier, omit the `local amber = ...` line.

Then verify:

```sh
rex config check && fleet --version
```

<details>
<summary>Alternative: install.sh or manual install</summary>

One command clones the source into `~/.local/share/rex-fleet-src`, checks out the latest release tag (or the default branch if there is none), then builds and installs `fleet` into `~/.local/bin` with mise:

```sh
curl -fsSL https://raw.githubusercontent.com/andrew-bierman/rex-fleet/main/install.sh | bash
fleet --version
```

From a clone, run `bash install.sh`. Re-running it updates the checkout and rebuilds. Options, all environment variables:

- `REF=v0.1.0 bash install.sh` pins a tag, branch or commit.
- `PREFIX=/some/dir bash install.sh` installs `/some/dir/bin/fleet`.
- `NO_BUILD=1 bash install.sh` only clones or updates, and prints the build commands. Without mise on `PATH` it does the same.
- `SRC_DIR=...` and `REPO_URL=...` change where the source lives and where it comes from.

Manual install:

```sh
git clone https://github.com/andrew-bierman/rex-fleet
cd rex-fleet
mise trust && mise install
mise run install          # builds, then copies fleet to ~/.local/bin
fleet --version
```

`mise run install` builds into `~/.cache/rex-fleet/` and installs `fleet` in `~/.local/bin`. Add that directory to your `PATH`. To install somewhere else, run `PREFIX=/some/dir mise run install`. That installs `/some/dir/bin/fleet`.

</details>

### Roll back to a known-good release

From the authenticated launcher clone, set `PILOT_ROLLBACK_TAG` and
`PILOT_ROLLBACK_COMMIT` to the approved tag and its full commit SHA. Reuse
the same disposable source checkout (`PILOT_SRC`) and absolute install
prefix (`PILOT_PREFIX`) from the candidate install. Review the approved
revision's `mise.toml` and its build and scratch paths before reinstalling.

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

Require the installer's `fleet --help ok` line for that prefix and a passing
identity check before running the rollback smoke. Repeat steps 2–4 with
`"$PILOT_PREFIX/bin/fleet"`, the same authorized host, a fresh `REX_FLEET_DIR`
and a unique `FLEET_SESSION_LABEL`. Capture `rex -S <one-label> ls` before
and after the trial to verify cleanup. [Manual one-host trial](#manual-one-host-trial).

## Quick start

```sh
# Show the plan: hosts, reachability, the exact command. Starts nothing.
fleet run --dry -- uptime

# Run on every host Rex lists. Shows the plan and asks first.
fleet run -- uptime

# Selected hosts, a shorter timeout, no prompt.
fleet run --yes --hosts 'web-*,db-1' --timeout 30s -- systemctl is-active tailscaled
```

With no hosts in `rex hosts list`, `--dry` prints this and exits 0, and a real run prints it with `fleet: ` in front and exits 64:

```
Rex lists no hosts on this machine (`rex hosts list`), so there is nothing to run on.
```

Sample summary from the end-to-end tests. Throwaway local Rex servers stand in for `alpha` and `bravo`. A fixture marks `charlie` unreachable.

```
┌─────────┬─────────────┬──────┬──────┬────────┬────────────────────────────────────┐
│ HOST    ┆ STATE       ┆ EXIT ┆ TIME ┆ OUTPUT ┆ NOTE                               │
╞═════════╪═════════════╪══════╪══════╪════════╪════════════════════════════════════╡
│ alpha   ┆ ok          ┆ 0    ┆ 0.1s ┆ 8 B    ┆                                    │
│ bravo   ┆ ok          ┆ 0    ┆ 0.1s ┆ 8 B    ┆                                    │
│ charlie ┆ unreachable ┆ -    ┆ -    ┆ -      ┆ not reachable from here: timed out │
└─────────┴─────────────┴──────┴──────┴────────┴────────────────────────────────────┘
ok 2  failed 0  unreachable 1  timeout 0  skipped 0
```

The host list comes from your local Rex (`rex hosts list`).

## Commands and flags

One command: `fleet run [FLAGS] -- COMMAND`. Several arguments after `--` run exactly as given, with no shell. One string containing spaces runs as `bash -c`. `--dry` shows the exact argv.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--hosts SELECTORS` | every host Rex lists | Comma-separated labels or globs, matched ignoring case. A selector that matches nothing is an error before anything runs. |
| `--timeout DURATION` | `60s` | How long to wait for the command on each host. On expiry the host is `timeout` and its session is killed. |
| `--check-timeout DURATION` | `5s` | Limit for the one reachability check (`rex hosts check`). |
| `--call-timeout DURATION` | `10s` | Limit for each short rex call (`new`, `capture`, `kill`). |
| `--parallel N` | `8` | Hosts running at once (1 to 256). |
| `--max-output SIZE` | `1MiB` | Most output kept per host. The tail is kept and the record says `truncated`. |
| `--tail LINES` | `10` | Lines of each host's output printed after the table (`0` for none). The full captured output is in the state directory. |
| `--dry` | off | Print the plan and stop. Starts no session and writes no record. |
| `--keep-panes` | off | Leave finished hosts' sessions open and list them. A timed-out command is still killed, and Ctrl-C always kills what is still running. |
| `-y`, `--yes` | off | Skip the confirmation. Required when stdin is not a terminal. |
| `--allow-secret-args` | off | Run a command that looks like it carries a secret. Without it such a command is refused (exit 64). Flagged arguments are redacted in the records either way. |

Durations look like `30s`, `2m`. Sizes look like `64KiB`, `1MiB`.

Long output: redirect it to a file on the host and read the file later.

```sh
fleet run --yes -- bash -c 'journalctl -u tailscaled --since -1h > ~/ts.log; wc -l ~/ts.log'
```

Do not put secrets on the command line. Arguments are visible in `ps` on the host and are saved in the run records. A command that looks like it carries a secret is flagged by `--dry` and refused on a real run unless you pass `--allow-secret-args`. Even then the flagged arguments are written as `<redacted>` in the records.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every host that ran finished `ok`. |
| 1 | At least one host `failed` (the command exited nonzero, or a transport error, a closed block, a server cap). |
| 2 | At least one host was `unreachable`, `timeout` or `skipped` (a selected host that never ran is not success). Wins over 1. |
| 64 | Usage error or safety refusal: empty command, no `--yes` without a terminal, a selector matching nothing, no hosts, every host skipped. Nothing ran. |
| 70 | Internal error, for example `rex` could not be started or its host list was not understood. |
| 130 | Interrupted by SIGINT, SIGTERM or SIGHUP (a closed terminal or a dropped SSH connection). Sessions were killed and a `run_finish` record says `interrupted`. |

Clap's own usage errors are mapped to 64 too, so 2 always means "a selected host was unreachable, timed out or was skipped".

## Configuration

There is no config file. Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `FLEET_REX_BIN` | `rex` | The rex binary to call. The tests point it at a shim. |
| `REX_FLEET_DIR` | `~/.local/state/rex-fleet/` | State directory for run records and captured output. |
| `FLEET_SESSION_LABEL` | `fleet-<random>` | Label given to the sessions fleet creates. |

Each real run appends JSON lines to `$REX_FLEET_DIR/runs/YYYY-MM-DD.jsonl` and saves each host's output under `$REX_FLEET_DIR/out/<run_id>/`. Directories are mode 0700 and files 0600. A dry run writes nothing. Fields and the mapping to [rex-ledger](https://github.com/andrew-bierman/rex-ledger) records are in [docs/DESIGN.md](docs/DESIGN.md#records).

## How it works

`fleet` drives the `rex` CLI. It reads the host list (`rex hosts list --json`) and checks reachability once (`rex hosts check --json`). For each reachable host it opens a terminal block (`rex -S HOST new ... --keep-open -- COMMAND`), waits for it (`rex wait`), captures the output (`rex capture`) and kills the session (`rex kill`). Rex's Tailscale support is the transport. There is no SSH layer.

Safety rules:

- It refuses an empty command, a secret-looking command without `--allow-secret-args`, and a run with no `--yes` when stdin is not a terminal (exit 64).
- It shows the exact command and host list first, and asks (default no).
- It only touches hosts that Rex lists and `rex hosts check` reports as `reachable`. If the check cannot be read, every host counts as unreachable. It never runs blind.
- Host labels must match `[A-Za-z0-9][A-Za-z0-9._-]{0,62}`. Others are `skipped`, never passed to `rex -S` or used as a filename.
- Every rex call is an argv list (never a shell string) with `--timeout` and `--autostart=false`, in a scrubbed environment.
- Text from hosts is stripped of escape sequences and control characters before it reaches your terminal.
- Sessions are tracked by the id `rex new --json` returned, never by label. They are killed after capture, on timeout, on error and on SIGINT, SIGTERM or SIGHUP. A second signal stops waiting and starts the kills without waiting for them.

Full design, classification table and prior art: [docs/DESIGN.md](docs/DESIGN.md).

## Limitations and what is untested

Known limits:

- One command per run. No stdin, file transfer, retries or per-host arguments. Each host runs the command once.
- Output is what the terminal block shows, with stdout and stderr merged. Full-screen programs show only their current screen. Rex drops the oldest scrollback lines on very long output, so `fleet` keeps the tail and flags `truncated`. Redirect long output to a file in the command.
- If `fleet` is killed with SIGKILL, the machine dies or a kill call fails, a session can be left on a host. `rex -S HOST ls` lists it and `rex -S HOST kill SESSION` removes it. `fleet` labels its sessions `fleet-<random>`.
- If `rex new` fails or times out on our side, the server may still have created a session. `fleet` looks for it by label and kills it. If that fails, the summary prints a WARNING with the manual commands. A session that appears after that look is not covered.
- The command's arguments are visible in `ps` on the host and are saved in the run records (cut to 2000 bytes).
- Concurrency is per `fleet` run. Two runs can hit the same host. Server session and block caps are reported as `error_kind: cap` and not retried.
- The host list is whatever the local Rex lists.
- A check row is attributed only when its identity (`label`, `host` or `name`, first one present) equals the configured label ignoring case. An alias value that differs from every listed label attributes nothing and that host reports `rex hosts check did not report this host`; there is no fuzzy alias matching.
- `rex` is preview software. `src/rex.rs` is the only place that builds its flags. An API revision other than 19 prints a warning.

The reasoning behind these (scrollback numbers, orphan recovery, id validation) is in [docs/DESIGN.md](docs/DESIGN.md).

One Mac-to-Linux trial over Tailscale verified host selection, command execution, output capture, and session cleanup. The Mac ran Rex `0.1.0-preview.19` (API 14), and the Linux server ran `0.1.0-preview.22` (API 19).

Still untested against real remote hosts:

- Orphan recovery after a failed or incomplete session creation response. Local tests simulate this with a shim.
- Non-reachable statuses from real hosts. The parser accepts several spellings (`label|host|name`, `status|state|reachable`) and fails closed on anything it cannot read.
- How long `rex hosts check` takes with a real down host. Rex says up to `--timeout` per host, in parallel.
- Whether `rex -S LABEL` accepts every label `hosts list` prints, and what `--autostart=false` does against a remote with no server.
- That `bash` exists on every target, and remote permission or auth failures.
- A fleet of more than a handful of hosts, and commands that run for hours.
- Rex version pairs beyond the trial above and the local `0.1.0-preview.22` tests.
- A cold install on a machine with no Rust toolchain and no build cache, and its timing.

Tested by running it: unit tests for classification, parsing, selection, sanitising, records and the safety rules. End-to-end runs against the real `rex` CLI and throwaway local servers (only the host list and reachability check come from fixtures) for success, a failing command, exit 1 versus timeout, cancel (SIGINT, SIGTERM, SIGHUP, double SIGINT, queued hosts), orphan recovery after a hung or truncated `new`, hostile ids, label collisions, unreachable and garbage-check simulation, a dead address, server caps, `--keep-panes`, duplicate session labels, ANSI, wrapped and huge output, empty and unsafe input, and `--dry`.

### Manual one-host trial

**MANUAL.** Start with a reachable host you control. The dry run should select exactly that host.

1. Build and note `fleet --version`.
2. Find its label with `rex hosts list --json` and verify it is reachable with `rex hosts check --json <one-label>`.
3. Dry run: `fleet run --dry --hosts <one-label> -- printf '%s\n' fleet-ok`.
4. Repeat without `--dry` and confirm the plan. Expect `ok`, exit 0, the output `fleet-ok`, and no leftover trial session in `rex -S <one-label> ls`.
5. Failure and timeout: `-- bash -c 'exit 3'` (expect `failed`, exit 1), then `--timeout 3s -- bash -c 'sleep 30'` (expect `timeout`, exit 2, session gone).
6. If a host is already offline, run the dry check against it. Expect `unreachable` without hanging past `--check-timeout`.
7. SIGINT: start `-- bash -c 'sleep 120'`, press Ctrl-C, confirm the session is gone on the host.
8. Check `~/.local/state/rex-fleet/runs/<today>.jsonl` has `run_start`, `host_event` and `run_finish`, and that `out/<run_id>/<host>.txt` exists.
9. Only then widen to several hosts.

## Related projects

- [rex-ledger](https://github.com/andrew-bierman/rex-ledger): activity ledger. It can import fleet's run records.
- [rex-status](https://github.com/andrew-bierman/rex-status): shell wrappers that report progress of long-running tools to your Rex tab.
- [rex-worktree-ops](https://github.com/andrew-bierman/rex-worktree-ops): per-worktree runtime isolation.
- [rex-composer](https://github.com/andrew-bierman/rex-composer): multi-line command composer.
- [rex-blocks](https://github.com/andrew-bierman/rex-blocks): command blocks in a small terminal UI beside the pane.
- [rex-markdown](https://github.com/andrew-bierman/rex-markdown): read your repo's Markdown beside your terminal.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). Forks are welcome; derivative works must remain open source under the same license.
