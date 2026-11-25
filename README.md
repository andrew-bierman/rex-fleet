# rex-fleet

`fleet run -- COMMAND` runs one command on your Rex hosts at once and tells you what happened on each: `ok`, `failed`, `unreachable`, `timeout` or `skipped`, with the output and a durable record. A dead host never stalls the run, and the Rex sessions it creates are killed afterwards, on success, error, timeout and on SIGINT, SIGTERM or SIGHUP. The exceptions: fleet itself is SIGKILLed or the machine dies, or a kill call fails. Then a session can be left on a host; `rex -S HOST ls` lists it (fleet's sessions are labelled `fleet-<random>`, shown in the summary when one is left) and `rex -S HOST kill SESSION` removes it.

It is a command runner. It is not the "fleet ops dashboard" (a live view of what agents and commands are running across machines); that is recorded as an open question in [docs/DESIGN.md](docs/DESIGN.md) and is design-only for now.

How it works, in one paragraph: `fleet` drives the `rex` CLI. It reads the host list (`rex hosts list --json`), checks reachability once (`rex hosts check --json`), then for each reachable host opens a terminal block there (`rex -S HOST new ... --keep-open -- COMMAND`), waits for it (`rex wait`), captures the output (`rex capture`) and kills the session (`rex kill`). Rex's own Tailscale support is the transport; there is no SSH layer.

## Install

The toolchain and every task go through [mise](https://mise.jdx.dev). Nothing is installed globally and nothing is built under `/tmp`.

```sh
cd ~/Code/rex-fleet
mise trust
mise run build      # release binary at ~/.cache/rex-fleet/target/release/fleet
mise run install    # optional: copies it to ~/.local/bin/fleet
```

`mise.toml` pins Rust 1.96.1 (with clippy and rustfmt, as in `rex-rune`) and points `CARGO_TARGET_DIR` and `TMPDIR` at `~/.cache/rex-fleet/` so build output and test scratch live on the SSD.

Other tasks: `mise run test` (unit, CLI and docs tests; no Rex needed), `mise run test:e2e` (end to end against throwaway local Rex servers; needs `rex` on `PATH`), `mise run lint` (rustfmt check and clippy with `-D warnings`).

Needs `rex` 0.1.0-preview.22 or newer (API revision 19) on `PATH`, and `bash` on every target host.

## Usage

```sh
# See the plan first: hosts, reachability, the exact command. Creates nothing.
fleet run --dry -- uptime

# Run on every host Rex lists. Shows the plan and asks for confirmation.
fleet run -- uptime

# Several arguments run exactly as given (no shell):
fleet run --hosts 'web-*,db-1' --timeout 30s -- systemctl is-active tailscaled

# One string with spaces is a script and runs as `bash -c`:
fleet run --yes -- 'df -h / && free -m'

# Long output: redirect to a file on the host and read the file later.
fleet run --yes -- bash -c 'journalctl -u tailscaled --since -1h > /tmp/ts.log; wc -l /tmp/ts.log'
```

The COMMAND goes after `--`. Rex executes it directly, not through a shell, so a lone string with whitespace is wrapped as `bash -c` and `--dry` shows the exact argv. Do not put secrets on the command line: arguments are visible in `ps` on the host and are saved in the run records. A command that looks like it carries a secret is flagged in `--dry` and refused on a real run unless you pass `--allow-secret-args`; even then the flagged arguments are written as `<redacted>` in the run records (they are still visible in `ps` on the host).

Sample summary (from a run against a throwaway local server, with a fixture marking `charlie` unreachable):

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

### Flags (`fleet run`)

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

Durations are like `30s`, `2m`. Sizes are like `64KiB`, `1MiB`. Environment: `FLEET_REX_BIN` (the rex binary, default `rex`), `REX_FLEET_DIR` (state directory), `FLEET_SESSION_LABEL` (label given to the sessions fleet creates, default `fleet-<random>`; the tests set `spike-rex-fleet`).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every host that ran finished `ok`. |
| 1 | At least one host `failed` (the command exited nonzero, or a transport error, a closed block, a server cap). |
| 2 | At least one host was `unreachable`, `timeout` or `skipped` (a selected host that never ran is not success). Wins over 1. |
| 64 | Usage error or safety refusal: empty command, no `--yes` without a terminal, a selector matching nothing, no hosts, every host skipped. Nothing ran. |
| 70 | Internal error, for example `rex` could not be started or its host list was not understood. |
| 130 | Interrupted by SIGINT, SIGTERM or SIGHUP (a closed terminal or a dropped SSH connection). Sessions were killed and a `run_finish` record says `interrupted`. |

Clap's own usage errors are mapped to 64 too, so 2 always means "a selected host was unreachable, timed out or was skipped".

## What is recorded

Under `$REX_FLEET_DIR` (default `~/.local/state/rex-fleet/`), directories mode 0700 and files 0600:

- `runs/YYYY-MM-DD.jsonl`: append-only, one JSON object per line, one `write` per line, under 4 KiB, rotated by local date. Kinds: `run_start`, `host_event` (one `finished` event per host), `run_finish`. Every line has `v` (1), `kind`, `source` (`rex-fleet`), `ts` (epoch ms), `run_id`, `host_machine`. Readers must ignore unknown fields and kinds.
- `out/<run_id>/<host>.txt`: the captured output (ANSI stripped by Rex), referenced by `output_ref` relative to the state directory.

Fields and the mapping to `~/Code/rex-ledger` records are in [docs/DESIGN.md](docs/DESIGN.md). `fleet` writes only its own directory; the ledger imports from it. A dry run writes nothing.

## Safety

- Refuses an empty or whitespace-only command, a secret-looking command without `--allow-secret-args`, and a run with no `--yes` when stdin is not a terminal (exit 64).
- Shows the exact command and host list before running, and asks (default no).
- Only touches hosts that Rex lists and that `rex hosts check` reports as `reachable`. If the check cannot be read, every host is treated as unreachable: it never runs blind.
- Host labels must match `[A-Za-z0-9][A-Za-z0-9._-]{0,62}`; others are `skipped`, never passed to `rex -S` or used as a filename.
- Every rex call is an argv list (never a shell string) with `--timeout` and `--autostart=false`, in a scrubbed environment (`REX_BLOCK`, `REX_SESSION` and similar are not passed on). `rex` children run in their own process group.
- Text from hosts (errors, output, labels) is stripped of escape sequences and control characters before it reaches your terminal.
- Sessions are tracked by the id `rex new --json` returned, never by label, and killed after capture, on timeout, on error and on SIGINT, SIGTERM or SIGHUP. A second signal gives up waiting and starts the kills without waiting for them.

## Honest limits

- One command per invocation: no stdin, no file transfer, no retries, no per-host arguments. Each host runs the command once.
- Output is what the terminal block shows, with stdout and stderr merged. Rex capture has no size flag and its scrollback drops the oldest lines (about 100,000; 95,714 kept of 200,000 was observed), so `fleet` keeps the tail and flags `truncated` and `scrollback_possibly_dropped`. Full-screen programs show only their current screen. Redirect long output to a file in the command.
- `timeout` and `failed` are decided from what `rex wait --json` printed, not from its exit code alone (a command that exits 1 and a wait that timed out both exit 1).
- If `rex new` times out on our side, exits nonzero, or prints JSON fleet cannot read, the server may still have created the session without fleet learning its id. Fleet then lists that host's sessions (`rex -S HOST ls --json`, read-only), and kills only those labelled with this run's `fleet-<random>` label that it was not already given. If the host cannot be listed or a kill fails, the summary prints a WARNING with the label and the `rex -S HOST ls` / `kill` commands. A `new` that lands on the server after the 0.5 s look is not covered. Not run against a remote; see UNTESTED.
- Session and block ids that a host returns must look like `session:<hex-and-dashes>` / `block:<...>`; anything else is a protocol error and is never placed in a command line. Later calls also put ids after `--` or in `--flag=value` form.
- The command's arguments are in `ps` on the host and in the run records (cut to 2000 bytes).
- Concurrency is per `fleet` invocation; two invocations can still hit the same host. Server caps (64 sessions, 1024 blocks by default, docs l.6906) are reported as `error_kind: cap`; fleet does not retry.
- The host list is whatever the local Rex lists. This machine's list is empty, so here `fleet run` refuses with "no hosts" (64) and `--dry` says so (0).
- `rex` is preview software; the wrapper in `src/rex.rs` is the only place flags are built, and an API revision other than 19 prints a warning.

## UNTESTED

Everything below has not been observed against a real remote host or a real non-empty host list. The end-to-end tests run the real `fleet` against the real `rex` CLI and real (throwaway, local) Rex servers, and only the host list and reachability check come from fixtures.

- Any execution over Tailscale: `new`, `wait`, `capture`, `kill` against a remote host, and the orphan recovery (`rex ls --json` by label after a failed `new`) against a remote host. Locally it is tested with a shim that creates the session and then hangs, cuts the JSON short or fails the listing.
- The exact JSON of `rex hosts check --json` per host. This machine has no hosts, so only `{"hosts":[]}` was seen. The parser accepts several spellings (`label|host|name`, `status|state|reachable`) and fails closed on anything it cannot read; `tests/fixtures/hosts_check_mixed.json` is an invented shape, not Rex output. The per-host fields of `rex hosts list --json` (`id`, `label`, `endpoints`) follow `rex api describe hosts.list`, but the CLI's wrapper (`home`, `hosts`, `warnings`) differs from that API schema (`hosts`, `hash`, `diagnostics`) and was seen only in the output for an empty list. `tests/fixtures/hosts_list.json` adds invented host rows (see its `_note`); the CLI's non-empty output was not seen. The parser reads only `label`.
- How long `rex hosts check` takes with a real down host (docs: up to `--timeout` per host, all in parallel).
- That `rex -S LABEL` accepts every label `hosts list` prints, and what `--autostart=false` does against a remote with no server.
- That `bash` exists on every target, and remote permission or auth failures.
- A fleet of more than a handful of hosts, and long-running (hours) commands.
- Behaviour on a machine where `rex` is a different build than 0.1.0-preview.22.

What is tested (by running it): unit tests for classification, parsing, selection, sanitising, records and the safety rules; end-to-end runs for success, a failing command, exit 1 versus timeout, cancel (SIGINT, SIGTERM, SIGHUP, double SIGINT, queued hosts), orphan recovery after a hung or truncated `new`, hostile ids, label collisions, unreachable and garbage-check simulation with the fake `rex` shim, a dead address, server session and block caps, `--keep-panes`, duplicate session labels, ANSI and wrapped and huge output, empty and unsafe input, and `--dry`.

## Manual one-host trial

**MANUAL. NOT YET RUN. No agent has run this; it creates one session on one real machine of yours. The remote path stays UNTESTED until you do.**

1. Build and note `fleet --version`.
2. Read-only: `rex hosts list --json` and `rex hosts check --json`. Save the raw check output as `tests/fixtures/hosts_check_real.json` (redact hostnames) so the parser fixture matches reality. If you have a host that is down, time `rex hosts check` with it.
3. Dry run: `fleet run --dry --hosts <one-label> -- bash -c 'uname -n; echo ok'`. The plan should list exactly one host, reachable.
4. Real run on that one harmless host: `fleet run --hosts <one-label> --timeout 30s -- bash -c 'uname -n; echo ok'`. Expect `ok`, exit 0, and `rex -S <label> ls` shows no leftover session.
5. Failure and timeout: `-- bash -c 'exit 3'` (expect `failed`, exit 1), then `--timeout 3s -- bash -c 'sleep 30'` (expect `timeout`, exit 2, session gone).
6. Unreachable: turn Tailscale off on that host (or use a stopped host) and rerun the dry run. Expect `unreachable` without hanging past `--check-timeout`.
7. SIGINT: start `-- bash -c 'sleep 120'`, press Ctrl-C, confirm the session is gone on the host.
8. Check `~/.local/state/rex-fleet/runs/<today>.jsonl` has `run_start`, `host_event`, `run_finish`, and that `out/<run_id>/<host>.txt` exists.
9. Only then widen to several hosts.

## Rex docs used

Line numbers refer to the cached copy at `~/.cache/rex-docs/llms-full.txt` (the Rex docs "llms-full" page, <https://www.superlogical.com/rex/docs/>).

| Used for | Rex docs section |
| --- | --- |
| Create a terminal block with a command | `rex new`, docs l.5882 (`--json`, `--keep-open`) |
| Wait for it and get the exit status | `rex wait`, docs l.6763 |
| Read its output | `rex capture`, docs l.6070 (`--trim`, `--unwrap`) |
| Clean up | `rex kill`, docs l.6096 |
| Host list | `rex hosts list`, docs l.7277 |
| Reachability | `rex hosts check`, docs l.7333 (statuses `reachable`, `not reachable from here`, `down`) |
| List sessions (orphan recovery) | `rex ls`, docs l.5895 (`--json`) |
| Version and API revision | `rex whoami`, docs l.7351 |
| `-S`, `--timeout`, `--autostart` | Global options, docs l.7587 |
| Server caps | `rex server run`, docs l.6878 (caps at l.6906) |
| Why not a config action | A Lua action running `rex.exec` has 30 seconds to finish (docs l.886, l.7729); a terminal block has no such limit |

## License

GPL-3.0-only (SPDX: `GPL-3.0-only`). See [LICENSE](LICENSE).
