# How it works, limitations, and manual trial

## How it works

`fleet` drives the `rex` CLI. It reads the host list (`rex hosts list --json`) and checks reachability once (`rex hosts check --json`). For each reachable host it opens a terminal block (`rex -S HOST new ... --keep-open -- COMMAND`), waits for it (`rex wait`), captures the output (`rex capture`) and kills the session (`rex kill`). Rex's Tailscale support is the transport. There is no SSH layer. A connection lost while waiting is re-attached up to three times while the host still lists the session, and a failed capture is retried once; the command itself is never re-run.

Safety rules:

- It refuses an empty command, a secret-looking command without `--allow-secret-args`, and a run with no `--yes` when stdin is not a terminal (exit 64).
- It shows the exact command and host list first, and asks (default no).
- It only touches hosts that Rex lists and `rex hosts check` reports as `reachable`. If the check cannot be read, every host counts as unreachable. It never runs blind.
- Host labels must match `[A-Za-z0-9][A-Za-z0-9._-]{0,62}`. Others are `skipped`, never passed to `rex -S` or used as a filename.
- Every rex call is an argv list (never a shell string) with `--timeout` and `--autostart=false`, in a scrubbed environment.
- Text from hosts is stripped of escape sequences and control characters before it reaches your terminal.
- Sessions are tracked by the id `rex new --json` returned, never by label. They are killed after capture, on timeout, on error and on SIGINT, SIGTERM or SIGHUP. A second signal stops waiting and starts the kills without waiting for them.

Full design, classification table and prior art: [DESIGN.md](DESIGN.md).

## Limitations and what is untested

Known limits:

- One command per run. No stdin, file transfer, command retries or per-host arguments. Each host runs the command once.
- If a connection lost while waiting is still down after three re-attaches, or the host stops answering or no longer lists the session, the host is `failed` with `error_kind: transport`. Its exit code is unknown, so `fleet` kills the session even though the command may still be running. On a link that keeps dropping, that report comes up to about 3 seconds later, plus the time the checks and repeated waits take.
- Output is what the terminal block shows, with stdout and stderr merged. Full-screen programs show only their current screen. Rex drops the oldest scrollback lines on very long output, so `fleet` keeps the tail and flags `truncated`. Redirect long output to a file in the command.
- If `fleet` is killed with SIGKILL, the machine dies or a kill call fails, a session can be left on a host. `rex -S HOST ls` lists it and `rex -S HOST kill SESSION` removes it. `fleet` labels its sessions `fleet-<random>-<n>`, one per host.
- If `rex new` fails or times out on our side, the server may still have created a session. `fleet` looks for it by label and kills it. If that fails, or `FLEET_SESSION_LABEL` is set (another session may share that label), the summary prints a WARNING with the manual commands. A session that appears after that look is not covered.
- If the host user's login shell startup files print something, it appears at the top of the captured output.
- The command's arguments are visible in `ps` on the host and are saved in the run records (cut to 2000 bytes).
- Concurrency is per `fleet` run. Two runs can hit the same host. Server session and block caps are reported as `error_kind: cap` and not retried.
- The host list is whatever the local Rex lists.
- A check row is attributed only when its identity (`label`, `host` or `name`, first one present) equals the configured label ignoring case. An alias value that differs from every listed label attributes nothing and that host reports `rex hosts check did not report this host`; there is no fuzzy alias matching.
- `rex` is preview software. `src/rex.rs` is the only place that builds its flags. An API revision other than 31 (Rex `1.0.1`) prints a warning.

The reasoning behind these (scrollback numbers, orphan recovery, id validation) is in [DESIGN.md](DESIGN.md).

One Mac-to-Linux trial over Tailscale verified host selection, command execution, output capture, and session cleanup. The Mac ran Rex `0.1.0-preview.19` (API 14), and the Linux server ran `0.1.0-preview.22` (API 19).

Still untested against real remote hosts:

- Orphan recovery after a failed or incomplete session creation response. Local tests simulate this with a shim.
- Non-reachable statuses from real hosts. The parser accepts several spellings (`label|host|name`, `status|state|reachable`) and fails closed on anything it cannot read.
- How long `rex hosts check` takes with a real down host. Rex says up to `--timeout` per host, in parallel.
- Whether `rex -S LABEL` accepts every label `hosts list` prints, and what `--autostart=false` does against a remote with no server.
- That `bash` exists on every target, and remote permission or auth failures.
- A fleet of more than a handful of hosts, and commands that run for hours.
- Rex version pairs beyond the trial above and the local `1.0.1` (API 31) tests.
- A cold install on a machine with no Rust toolchain and no build cache, and its timing.

Tested by running it: unit tests for classification, parsing, selection, sanitising, records and the safety rules. End-to-end runs against the real `rex` CLI and throwaway local servers (the failure cases take the host list and reachability check from fixtures; `tests/e2e_rex.py` uses a real private host registry) for success, a failing command, exit 1 versus timeout, cancel (SIGINT, SIGTERM, SIGHUP, double SIGINT, queued hosts), orphan recovery after a hung or truncated `new`, hostile ids, label collisions, unreachable and garbage-check simulation, a dead address, server caps, `--keep-panes`, duplicate session labels, ANSI, wrapped and huge output, empty and unsafe input, and `--dry`.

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
