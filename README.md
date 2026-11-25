# rex-fleet

`fleet run -- COMMAND` runs one command on your Rex hosts at once and reports `ok`, `failed`, `unreachable`, `timeout` or `skipped` for each.

## Why

You have several machines running Rex and no way to ask "run this on all of them and tell me what happened". Hosts sleep, drop off the tailnet or fail, so partial failure is normal. `fleet` treats it that way: a dead host never stalls the run, every host gets one result, and the Rex sessions it creates are killed afterwards.

## Install

You need:

- `rex` 0.1.0-preview.22 or newer (API revision 19) on `PATH`, and `bash` on every target host. `rex --version` does not exist; check with `rex whoami --json` (see `rex_version` and `api_revision`).
- At least one host in `rex hosts list`. With none, `fleet` has nothing to run on.
- [mise](https://mise.jdx.dev), which installs the pinned Rust toolchain (1.96.1).

```sh
git clone https://github.com/andrew-bierman/rex-fleet
cd rex-fleet
mise trust && mise install
mise run install          # builds, then copies fleet to ~/.local/bin
fleet --version
```

`mise run install` writes only `~/.local/bin/fleet`. Use `PREFIX=/some/dir mise run install` for `/some/dir/bin`. The default uses the same code path (`PREFIX` defaults to `~/.local`). Build output goes to `~/.cache/rex-fleet/`, not the repo. The first build downloads the Rust toolchain and compiles the dependencies, so it is slower than later ones. Make sure `~/.local/bin` is on your `PATH`.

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

Sample summary. This is output from the end-to-end tests, not from real remote machines: throwaway local Rex servers stand in for `alpha` and `bravo`, and a fixture marks `charlie` unreachable. No transcript from a real remote host has been captured (see [Limitations and what is untested](#limitations-and-what-is-untested)).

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
- `rex` is preview software. `src/rex.rs` is the only place that builds its flags. An API revision other than 19 prints a warning.

The reasoning behind these (scrollback numbers, orphan recovery, id validation) is in [docs/DESIGN.md](docs/DESIGN.md).

Not observed against a real remote host or a real non-empty host list:

- Any run over Tailscale: `new`, `wait`, `capture` and `kill` on a remote host, and orphan recovery against a remote. Locally, a shim creates the session and then hangs, cuts the JSON short or fails the listing.
- The exact JSON of `rex hosts check --json` per host. Only `{"hosts":[]}` was seen. The parser accepts several spellings (`label|host|name`, `status|state|reachable`) and fails closed on anything it cannot read. `tests/fixtures/hosts_check_mixed.json` is an invented shape, not Rex output.
- The non-empty output of `rex hosts list --json`. The CLI wrapper (`home`, `hosts`, `warnings`) differs from the API schema in `rex api describe hosts.list` and was seen only for an empty list. `tests/fixtures/hosts_list.json` has invented rows. The parser reads only `label`.
- How long `rex hosts check` takes with a real down host. Rex says up to `--timeout` per host, in parallel.
- Whether `rex -S LABEL` accepts every label `hosts list` prints, and what `--autostart=false` does against a remote with no server.
- That `bash` exists on every target, and remote permission or auth failures.
- A fleet of more than a handful of hosts, and commands that run for hours.
- A `rex` build other than 0.1.0-preview.22.
- A cold install on a machine with no Rust toolchain and no build cache, and its timing.

Tested by running it: unit tests for classification, parsing, selection, sanitising, records and the safety rules. End-to-end runs against the real `rex` CLI and throwaway local servers (only the host list and reachability check come from fixtures) for success, a failing command, exit 1 versus timeout, cancel (SIGINT, SIGTERM, SIGHUP, double SIGINT, queued hosts), orphan recovery after a hung or truncated `new`, hostile ids, label collisions, unreachable and garbage-check simulation, a dead address, server caps, `--keep-panes`, duplicate session labels, ANSI, wrapped and huge output, empty and unsafe input, and `--dry`.

### Manual one-host trial

**MANUAL. Not yet run.** No agent has run this. It creates one session on one real machine of yours, and the remote path stays untested until you do.

1. Build and note `fleet --version`.
2. Read-only: `rex hosts list --json` and `rex hosts check --json`. Save the raw check output as `tests/fixtures/hosts_check_real.json` (redact hostnames) so the parser fixture matches reality. If you have a host that is down, time `rex hosts check` with it.
3. Dry run: `fleet run --dry --hosts <one-label> -- bash -c 'uname -n; echo ok'`. The plan should list exactly one host, reachable.
4. Real run on that one harmless host: `fleet run --hosts <one-label> --timeout 30s -- bash -c 'uname -n; echo ok'`. Expect `ok`, exit 0, and no leftover session in `rex -S <label> ls`.
5. Failure and timeout: `-- bash -c 'exit 3'` (expect `failed`, exit 1), then `--timeout 3s -- bash -c 'sleep 30'` (expect `timeout`, exit 2, session gone).
6. Unreachable: turn Tailscale off on that host (or use a stopped host) and rerun the dry run. Expect `unreachable` without hanging past `--check-timeout`.
7. SIGINT: start `-- bash -c 'sleep 120'`, press Ctrl-C, confirm the session is gone on the host.
8. Check `~/.local/state/rex-fleet/runs/<today>.jsonl` has `run_start`, `host_event` and `run_finish`, and that `out/<run_id>/<host>.txt` exists.
9. Only then widen to several hosts.

## Related projects

- [rex-ledger](https://github.com/andrew-bierman/rex-ledger): activity ledger. It can import fleet's run records.
- [rex-status](https://github.com/andrew-bierman/rex-status): shell wrappers that report progress of long-running tools to your Rex tab.
- [rex-worktree-ops](https://github.com/andrew-bierman/rex-worktree-ops): per-worktree runtime isolation.
- [rex-broadcast](https://github.com/andrew-bierman/rex-broadcast): send text or a command to several panes at once.
- [rex-composer](https://github.com/andrew-bierman/rex-composer): multi-line command composer.
- [rex-blocks](https://github.com/andrew-bierman/rex-blocks): command blocks in a small terminal UI beside the pane.
- [rex-markdown](https://github.com/andrew-bierman/rex-markdown): read your repo's Markdown beside your terminal.

## License

GPL-3.0-only (SPDX: `GPL-3.0-only`). See [LICENSE](LICENSE).
