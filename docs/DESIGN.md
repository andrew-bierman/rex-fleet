# rex-fleet design

Evidence labels used below. OBSERVED: seen on a local machine with no remote hosts, against rex 0.1.0-preview.22 (API revision 19); the end-to-end tests now run against rex 1.0.1 (API revision 31), the revision this build expects. DOCS: read in the public Rex docs (<https://www.superlogical.com/rex/docs/>); "docs l.N" is a line number in the page's plain-text export (`llms-full.txt`) as fetched in November 2026. UNTESTED: no Rex server has shown it. Every Rex command or API method named in backticks on this page carries its docs line on the same line. Line numbers move when the docs change, and they cannot be checked without a saved copy of that export; see [Rex docs used](#rex-docs-used).

The user-facing guide is the [README](../README.md). A write-up of the first review round is kept in [history/](history/) for reference; it is not current docs.

## What it is for

Run one command on a chosen set of your own Rex hosts, and get one clear result per host without a dead host stalling the run or a session being left behind. Hosts, reachability and transport all come from Rex: Rex's Tailscale support is the transport, so there is no SSH layer and no inventory file.

Rex has no remote-exec primitive in config: a Lua action's `rex.exec` has 30 seconds to finish (docs l.886, l.7729), and it runs locally, not on a remote host (from the design research; not re-tested). The supported way to run something on a host is a terminal block there, driven from the CLI with `-S`. That is what `fleet` does.

## Flow

```
fleet run [flags] -- COMMAND
  prepare + safety      empty command? secret-looking args? one string -> bash -c
  rex hosts list        -> selection (labels/globs) -> invalid labels become skipped
  --retry?              keeps hosts not ok in that run; one Rex no longer lists becomes skipped
  --exclude?            drops matching hosts from the selection; one matching nothing -> exit 64
  --skip-recent?        hosts whose newest recorded result failed become skipped
  rex hosts check       -> only "reachable" survives; unreadable output fails closed
  --dry?                print the plan, exit 0 (no session, no file)
  confirm               --yes, or a terminal prompt; no tty and no --yes -> exit 64
  run_start record
  fan-out (semaphore = --parallel), per host:
      new --json --keep-open -- ARGV     register the session id immediately
      wait -s S B --for T --json         classify by stdout JSON
      capture -s S -b B --trim --unwrap  cap to the tail, write the output file
      kill S                             unless --keep-panes (always if unfinished)
      host_event record
  SIGINT/SIGTERM/SIGHUP anywhere -> stop spawning, abort waits, kill what is registered
  run_finish record, summary table (or one JSON document with --json), exit code
```

Rex commands and where the docs describe them:

- `rex hosts list --json` (docs l.7277): the host list. `-S` does not apply to `rex hosts` (docs l.7270), so it is called without `-S`.
- `rex hosts check --json LABEL...` (docs l.7333): all hosts tried at once, each up to `--timeout`; the command succeeds whatever it finds. STATUS is `reachable`, `not reachable from here` or `down`.
- `rex -S HOST new LABEL --json --keep-open -- ARGV...` (docs l.5882): creates the session and block. OBSERVED output: `{session_id, initial_windows:[{window_id, block_ids[], revision}]}`. Rex does not parse the command as shell syntax (OBSERVED: `echo a; false` as one string gives exit 127), and argv is preserved exactly. The host user's login shell supplies the environment, so anything its startup files print comes first in the captured output (OBSERVED, rex 1.0.1).
- `rex -S HOST wait -s S B --for T --json` (docs l.6763): with `--keep-open` it returns the child's exit code and can be repeated.
- `rex -S HOST capture -s S -b B --trim --unwrap` (docs l.6070): text format strips ANSI (OBSERVED); `--unwrap` joins wrapped rows (OBSERVED, a 300-character line came back as 80,80,80,60 without it).
- `rex -S HOST ls --json` (docs l.5895): read-only. OBSERVED `{"sessions":[{"session_id","label"}]}`. Used only to find sessions a failed `new` may have left behind.
- `rex -S HOST kill S` (docs l.6096): no options; a nonexistent id exits 3 "not a valid session ID" (OBSERVED), which fleet treats as already gone.
- `rex whoami --json` (docs l.7351): `rex_version` and `api_revision`, printed in the plan and recorded in `run_start`. A revision other than 31 prints a warning, never a refusal.
- Global options `-S`, `--timeout`, `--autostart` (docs l.7587): every call carries `--timeout` and `--autostart=false`, so a dead host fails fast and fleet can never start a server on a host.

## Decisions

| Decision | Why |
| --- | --- |
| Rust, single binary, edition 2024, toolchain pinned in `mise.toml` | Same stack as the author's other Rex tooling (rex-rune's terminal UI: anyhow, serde, serde_json, edition 2024, mise-managed Rust). Go (as in abacus) was acceptable but there was no reason to switch stacks. |
| The `rex` CLI is the transport, wrapped in one module (`src/rex.rs`) | Rex is preview software and flags may change; one place builds argv. Calls are argv lists, never shell strings. `FLEET_REX_BIN` swaps the binary so tests can use a shim. |
| Session ids, never labels | Duplicate session labels are allowed and make label targets "ambiguous" (OBSERVED). The generated label `fleet-<random>-<n>`, different on every host, is only used to find a session whose `new` did not return cleanly. |
| The command is wrapped as `bash -c` only when it is a single string with whitespace | Rex does not parse shell syntax (OBSERVED). Several arguments pass through exactly. `--dry` shows the real argv. Needs `bash` on the target (UNTESTED remotely). |
| Classify by the presence of the `wait` JSON, not by exit code | A command that exits 1 and a wait that timed out both exit 1 (OBSERVED, docs l.6763). See the table below. |
| One reachability check, fail closed | `rex hosts check` is concurrent and bounded (docs l.7333). A one-host trial returned a labeled row with `status: "reachable"`. Unreadable output still marks every host unreachable. |
| Dry run writes nothing | A dry run is not a run; no phantom records in the ledger. |
| Output is capped by fleet, after capture, keeping the tail | Capture has no size flag, a 5,000,001-byte line came back whole, and scrollback silently drops the oldest lines (95,714 of 200,000 kept; docs say about 64 MiB or 100k lines). |
| A command with no exit code (timed out, or its wait failed) is always killed, even with `--keep-panes` | Its command may still be running; leaving it leaks a session against the server cap. Ctrl-C likewise kills everything still running. |
| fleet writes its own directory, not the ledger's | The ledger schema is not final; the ledger imports through the mapping below. |

### Classification

`rex wait --json` (docs l.6763) prints `{"exit_code":N,...}` on stdout only when the child's status is known (OBSERVED). `classify` is a pure function over (stdout, stderr, exit code):

| stdout JSON | stderr | State |
| --- | --- | --- |
| `{"exit_code":0}` | any | `ok` |
| `{"exit_code":N}`, N > 0 | `exit status N` | `failed`, `exit_code` N |
| none | `wait timed out after ...` | `timeout`; the session is killed |
| none | `block ... closed` | `failed`, `error_kind: closed` (killed from outside) |
| none | anything else | `failed`, `error_kind: transport`, first stderr line sanitised |

A connection timeout reads `timed out after 3s; increase --timeout` (OBSERVED) and contains no `wait timed out`, so it is a transport error, not a command timeout. Exit codes above 255 are reduced modulo 256 by Rex (docs l.6763).

### Server caps

Defaults are 64 sessions, 1024 blocks, 64 windows per session and 64 panes per window (`rex server run`, docs l.6878, l.6906-6909). They are not visible in `server.status` (OBSERVED), so fleet learns of them only from the failure: `status=409 code=conflict` with "server already has its maximum of N sessions" or "limit reached: the server already has its maximum of N blocks" (the second surfaces on `new` prefixed `initial_windows[0]:`). Both are `error_kind: cap`. When the block cap is hit no stray session is left behind (OBSERVED on an isolated server with `--max-blocks 1`). v0 spawns exactly once per host, so "stop spawning on a capped host" is satisfied by construction; it would matter for a future multi-command mode.

### Cleanup and signals

Every session id is registered the moment `new --json` returns and removed when its kill succeeds (or reports it is already gone). The first SIGINT, SIGTERM or SIGHUP cancels a shared token: queued hosts become `skipped`, hosts in flight stop waiting and become `failed` with `error_kind: interrupted`, then every registered session is killed with bounded concurrency, and `run_finish` records `interrupted: true` and exit 130. A second signal does not wait: it starts `rex kill` (docs l.6096) for whatever is still registered, prints the label and host of any `new` still in flight, and exits 130 without a `run_finish` record. `rex` children run in their own process group, so a terminal Ctrl-C reaches fleet alone and the cleanup `rex kill` calls are not killed with it. `new` is not raced against cancellation, because dropping it mid-flight could orphan a session. A `new` that timed out, by Rex's `--timeout` or fleet's own guard, is looked for by label after a short pause; if nothing is there yet, the result still warns that the session may appear. Cleanup also runs after a normal run, which catches a session whose task panicked or whose first kill failed.


If `new` still fails to return cleanly (guard timeout, nonzero exit, unreadable JSON) the server may have created a session fleet has no id for. Fleet then runs `rex -S HOST ls --json` (docs l.5895) and kills sessions carrying the `fleet-<random>-<n>` label it gave this host in this run that it was not given an id for (docs l.6096). The host number matters: two labels can name one server. It does not look when the server refused the create at a limit, and it kills nothing by label when `FLEET_SESSION_LABEL` is set, because that label may belong to someone else's session. If it cannot list or kill, the summary and the record carry a warning naming the label and the manual commands. Ids a host returns are validated (`session:` / `block:` plus hex and dashes) and placed after `--` or in `--flag=value` form, so a hostile host cannot inject flags into later calls.

### Canary

`--canary N` (`src/canary.rs`) is two fan-outs in a row over the hosts that are due to run: the first N, then the rest. The second starts only when every result of the first is `ok`; a failure, a timeout or trouble on this machine all hold it back, because none of them shows that the command is safe. Hosts held back are `skipped` with `canary_failed`, so `--skip-recent` and `fleet health` do not blame them. Both waves share the cancel token and the session registry, so signals work as in a run without the flag. Canary sessions are labelled `fleet-<random>-canary-<n>`: each fan-out numbers its hosts from 1, and no two hosts of a run may share a label.

### Retry

`--retry RUN` (`src/retry.rs`) takes hosts, never the command, from a past run's records: the recorded command may be cut or redacted, and a fixed command is the usual reason to retry. It fails closed where the records leave doubt. A run with no `run_finish` may still be running, and its hosts would get the command twice. A run whose final counts exceed the hosts its records name has lost some. Hosts Rex no longer lists stay in the plan as `skipped` with `not_listed`, so a retry that could not reach every owed host does not exit 0.

### Records

Directory `$REX_FLEET_DIR`, default `${XDG_STATE_HOME:-~/.local/state}/rex-fleet/` (the `directories` crate); directories 0700, files 0600.

```
runs/2026-11-24.jsonl          run_start, host_event, run_finish (append-only, per local day of the event)
out/<run_id>/<host>.txt        captured output, referenced by output_ref (relative to the state dir)
```

Each line is one JSON object written with a single `write(2)` to an `O_APPEND` file and kept under 4 KiB (the command is cut to 2000 bytes first, then error text, then the host list, which sets `hosts_selected_trunc`). Common fields: `v` (1), `kind`, `source` (`rex-fleet`), `ts` (epoch ms), `run_id` (a ULID), `host_machine`. Readers ignore unknown fields and kinds; fleet only adds fields and bumps `v` for a breaking change.

`host_event` (`event: "finished"`, one per host): `host`, `state` (`ok|failed|unreachable|timeout|skipped`), `exit_code` (null unless the child's status is known), `duration_ms` (from just before `new` to just after `wait` returns), `output_ref`, `output_bytes`, `truncated`, `scrollback_possibly_dropped`, `error` (one sanitised line under 300 characters), `error_kind`, `session`, `block`, `killed`, `kill_error`. `orphans_killed` (ids found by label and killed after a `new` that did not return cleanly), `orphan_warning`. `error_kind` values: `unreachable`, `check_unparsed`, `check_failed`, `not_checked`, `invalid_label`, `duplicate_label`, `recent_failure`, `canary_failed`, `not_listed`, `transport`, `protocol`, `cap`, `closed`, `timeout`, `capture`, `store`, `interrupted`, `signal` (the command was ended by a signal; `exit_code` is -1), `internal`. The non-terminal events `spawned` and `cleaned_up` are not emitted in v0.

`fleet status` and `fleet show` (`src/history.rs`, `src/inspect.rs`) read these files back and never write. A run is put together from every line with its `run_id`, so one that crosses midnight is whole. The id is a ULID and carries the start time, which bounds the day files a lookup reads. An unusable line is counted, never fatal. `output_ref` is treated as untrusted: only the path fleet itself would have written, `out/<run_id>/<host>.txt`, is opened, and not through a link. `fleet health` (`src/health.rs`) reads them the same way and groups the results by host; it counts the results `--skip-recent` counts, so the two agree on which hosts are failing.

Mapping to a [rex-ledger](https://github.com/andrew-bierman/rex-ledger) `command` record (its `docs/DESIGN.md`, data format v1; for the ledger side to implement, its schema is not final): `kind:"command"`, `id:"fleet.<run_id>.<host>"`, `ts` = `ts - duration_ms`, `dur_ms` = `duration_ms`, `exit` = `exit_code`, `cmd` = the shell-quoted argv from `run_start`, `host` = the remote host, `actor:"agent"`, `actor_src:"rex-fleet"`, plus extras `fleet_run`, `state`, `output_ref` that readers without them ignore. A ledger `snippet` can come from the tail 4000 bytes of the referenced output file.

### Safety

- Empty or whitespace-only command: refuse (64). No terminal and no `--yes`: refuse (64). The confirm screen prints the exact argv and the host list.
- No secrets on argv. A heuristic (`KEY=value` with a literal value, secret-looking flags such as `--db-password`, bearer tokens, JWTs and well-known token prefixes, a password in a URL, long token-like arguments; a flag followed by a value is also caught as words of a script string) warns in `--dry` and refuses a real run unless `--allow-secret-args` is given, in which case flagged arguments are `<redacted>` in `run_start.cmd`; it is a heuristic, not a guarantee. No stdin and no environment forwarding exist in v0 to carry secrets another way.
- Host labels must match `[A-Za-z0-9][A-Za-z0-9._-]{0,62}` before they are placed after `-S` or used as a filename (the same idea as `core.ValidHandoffHost` in the abacus project, which is Go and was not copied). Others are `skipped` with a sanitised stand-in label that carries the host's position (`bad_label_rm (invalid label #2)`), so it can never collide with a real host. A label repeating an earlier one ignoring case is `skipped` (`duplicate_label`). Results are kept by position, not by label. A skipped host makes the exit code 2.
- All text echoed to the terminal passes `sanitize`: escape sequences (CSI, OSC, DCS and friends) are stripped (an unterminated one takes at most the rest of its line), remaining control characters become `\xNN`, and bidirectional, zero-width, tag and line-separator characters become `\u{NNNN}`. Stored output files hold the captured text as data.
- rex runs with a scrubbed environment: `PATH`, `HOME`, `USER`, `LANG`, `TMPDIR`, the XDG variables and `REX_CONFIG`, `REX_HOME`, `REX_RUNTIME_DIR`. `REX_BLOCK`, `REX_SESSION`, `REX_CLIENT` and `REX_SERVER` are dropped so a call is never tied to the Rex session fleet happens to run in.

## Testing

`mise run test` runs unit tests (classification table, argv construction, parsing, selection, sanitising, record size limits, concurrent writers, day rotation, exit-code matrix), CLI tests and a docs lint (every flag in `docs/REFERENCE.md`, every `rex` command in this file cited). `mise run test:e2e` runs the real `fleet` binary against the real `rex` CLI on throwaway local servers started with `rex server run --listen unix://PATH --state-dir DIR --config EMPTY.lua --restore=false` (docs l.6878) and stopped with `rex -S unix://PATH server stop`. A shim (`tests/shim/fake-rex`, selected with `FLEET_REX_BIN`) answers `rex hosts list` and `rex hosts check` from fixtures, because the test setup has no real hosts, and rewrites `-S LABEL` to a local test server's socket for everything else. Sessions made by the tests are labelled `fleet-test` on those isolated servers only; the live server is never targeted. See [LIMITATIONS.md](LIMITATIONS.md#limitations-and-what-is-untested) for what this cannot cover. `tests/e2e_rex.py` uses no shim: it registers hosts with `rex hosts add` (docs l.7270) on a private home server selected with `REX_RUNTIME_DIR`, so the host list, the reachability check and label routing are Rex's own.

## Later (design only)

- **Live per-host panes.** One labelled pane per host streaming output as it happens: `rex split` (docs l.5941) or `rex new --window` (docs l.5882) on each host, with `rex events -s SESSION` for block events (docs l.6740; block events need `-s`). Not built: it needs a client that shows panes, and it changes cleanup (a person may close a pane).
- **Fleet ops dashboard.** An idea raised early on was "fleet ops as an agent dashboard, different from the notifications Rex shows natively". That reads as a live view of which agents and commands run on which machines, which overlaps rex-agents and rexboard rather than a command runner. It is recorded as an open question and treated as design-only: the records are shaped (one line per host event, versioned, append-only) so a dashboard or the ledger can read them later.

## Prior art and libraries

Researched from public projects and the author's other Rex repos. Adopted means an idea or behaviour used here; rejected means not used as a base, with the reason.

| Prior art | Adopted | Rejected, and why |
| --- | --- | --- |
| **rexboard** (`rexboard-snapshot.lua`) | A per-host snapshot guarded with `pcall`, so one failing host becomes an error entry, not a failed run; an explicit exclude list. | As a base: it is a Lua dashboard inside a config action, and `rex.servers()` and `rex.server(label)` depend on the client when called from config actions (the research notes), while a config action has 30 seconds to finish (docs l.886, l.7729). The CLI route is the reliable one. |
| **rex-agents `remote.lua`** | A fresh connection on every poll (a long-lived one does not recover after sleep or a network change; fleet makes new `rex` processes per call). A skip list for hosts that failed recently, built here as `--skip-recent` over the run records. Reporting `reachable` plus an error per host. | The transport: it runs through `rex do` (docs l.5975), which is the same 30-second config-action route. |
| **grikomsn `universe` fleet skill** (`universe-fleet.md`) | Inventory first (here: Rex's own host list); never fan out probes that can hang on a login URL (here: one bounded `rex hosts check`, docs l.7333, and a `--timeout` on every call); dedupe by machine is noted, not built; "no stdin, don't push secrets"; kill only your own sessions (here: by id from `new --json`). | The ssh-first transport, the git-ignored `fleet.toml` inventory and the dotfile-sync tasks. fleet is Rex-only. |
| **rex-rune cross-server relay design** (`rune-relay.md`) | Its warning that acting on host B as the user is a separate, stronger permission than controlling one window; fleet sticks to what `rex -S HOST ...` already allows the user to do. | The relay itself (its own conclusion was "don't build it yet"). |
| **pyinfra, ClusterShell, GNU parallel** | Delegable for semantics only: plan first like pyinfra's `--dry`; node-set globbing like ClusterShell's `-w` (here `--hosts` globs); bounded `-j` and grouped output like parallel's `-j` and `--group` (here `--parallel` and per-host output). | As tools for Rex hosts: they speak SSH, and the hosts are reached over Rex's Tailscale transport, not SSH. Using them would add a second, unmanaged credential path and could not create or kill Rex sessions. |
| **abacus read-only rex adapter** (`internal/rex/argv.go` in the abacus project) | Safety conventions: argv-only construction, `--autostart=false`, validated host labels, a read-only posture where possible. | Code reuse: it is Go. |
| **rex-ledger data format** | Version field, `kind`, ignore-unknown, per-day files, one atomic append per line, small lines. | Writing into the ledger's directory (its schema is not final). |

Crates (all maintained, none hand-rolled in their place): `clap` (arguments and help; usage errors remapped to exit 64), `tokio` and `tokio-util` (processes, timeouts, signals, `CancellationToken`), `serde` and `serde_json` (JSON in and out), `anyhow` (errors), `comfy-table` (summary table), `directories` (XDG state path), `globset` (host globs, case-insensitive), `humantime` and `bytesize` (durations and sizes), `regex` (secrets heuristic), `shlex` (quoting the command for display, splitting a script for the secrets heuristic), `ulid` (time-sortable run ids), `chrono` (local-date file rotation), `gethostname`. Dev: `tempfile`, `libc` (sending signals to the child in tests).

## Open questions

Each has a conservative default; none blocks v0.

1. Is the "fleet ops dashboard" the same thing as this runner? Default: no; design-only above.
2. The failing states in `rex hosts check --json` (docs l.7333; UNTESTED on real hosts). The reachable row was observed during the one-host trial. Tests cover the remaining status shapes with fixtures.
3. Real `rex hosts check` latency against down hosts (docs l.7333: up to `--timeout` each, in parallel). Default `--check-timeout 5s`.
4. Does a real fleet live on another machine whose Rex has the host list? The development machine's list is empty. Default: fleet uses the local Rex's list; a `--via LABEL` option only if asked.
5. Should the ledger ingest fleet's JSONL directly? Default: fleet writes only its own directory.
6. Exit code when every host is skipped: 64 with a message.
7. `bash -c` only; a `--shell` flag is possible later.
8. Secrets beyond a heuristic (a command read from a file, env var names). Default: none in v0.
9. Does `rex -S LABEL` accept the label printed by `hosts list` for every host, and does a remote need `--autostart` for first contact? UNTESTED; fleet always passes `--autostart=false`.

## Rex docs used

Line numbers refer to the plain-text export (`llms-full.txt`) of the public Rex docs (<https://www.superlogical.com/rex/docs/>), as fetched in November 2026. The page has no stable line numbers, so find each entry by the command name. The docs tests check these cites only when they find a saved copy of that export (see `tests/docs.rs`); on any other machine, including CI, those line checks are skipped, so the cites are unverified there.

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
