---
title: "rex-fleet v0: a command runner across Rex hosts"
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
date: 2026-11-24
---

# rex-fleet v0: a command runner across Rex hosts

Notes on evidence labels: OBSERVED means seen on this machine against rex 0.1.0-preview.22 (api rev 19) in the spike (`~/.cache/rex-fleet/spike.md`). DOCS means read in `~/.cache/rex-docs/llms-full.txt` (line numbers are that file's). UNTESTED means no Rex server here has shown it. The remote path (anything over Tailscale) is UNTESTED until the manual trial in this plan.

## Goal Capsule

- **Objective:** The user can run one command on a chosen set of their own Rex hosts at once and get back, for every host, a clear result (ok, failed, unreachable, timeout, skipped), its output, and a durable record, without a dead host stalling the run and without leaving stray sessions behind.
- **Means:** A single Rust binary `fleet` that drives the `rex` CLI (one terminal block per host) and writes append-only JSONL plus per-host output files (KTD1, KTD2).
- **Authority hierarchy:** the user's request in the harness header, then this plan, then the spike notes, then the brief.
- **Stop conditions:** Stop and report if any test would need to create a session on a non-local server, if a Rex flag used here is not confirmed by `--help`/`rex api describe`, or if the build needs `/tmp`.
- **Execution profile:** one local repo (`~/Code/rex-fleet`), small logical commits with Gitmoji subjects, no remote, no push, no PR, no LICENSE. `ce-work` implements; the user does the manual trial (U12).

## Product Contract

### Summary

`fleet run [--hosts glob|label,label] [--timeout 60s] [--parallel 8] [--dry] [--keep-panes] [--yes] -- cmd` resolves hosts from Rex, checks reachability, fans out with bounded concurrency, runs `cmd` as a terminal block on each reachable host, collects exit code and output, kills what it created, prints a summary table, and appends records for later ingestion by `~/Code/rex-ledger`.

### Problem Frame

The user owns several machines on a tailnet that run Rex servers. There is no way today to ask "run this on all of them and tell me what happened." Rex has no remote-exec primitive in config (`rex.exec` is local only), so the only supported way to run something on a host is a terminal block there (`rex -S L new ... --keep-open --json`, then `wait`, `capture`, `kill`). Partial failure is the normal case: hosts sleep, drop off the tailnet, or run something that fails. The tool must treat that as ordinary and always say what happened per host.

### Requirements

- R1. `fleet run ... -- cmd` runs `cmd` on each selected reachable host and always emits exactly one terminal per-host record with `state` in `ok|failed|unreachable|timeout|skipped`.
- R2. Host selection: `--hosts` accepts comma-separated labels and globs; default is all hosts from `rex hosts list --json`. Unknown selectors that match nothing are an error before any run (not silent).
- R3. Unreachable hosts are dropped after one `rex hosts check --json` and get an `unreachable` record. No per-host call waits out a connection timeout (every per-host rex call passes a short global `--timeout`).
- R4. Concurrency is bounded by `--parallel` (default 8). Each host runs on its own server, so this does not approach one server's session cap, but sessions are always cleaned up (R9).
- R5. Per-host timeout `--timeout` (default 60s) bounds the wait for the command. On expiry state is `timeout` and the session is killed.
- R6. Classification is by `rex wait --json` stdout JSON presence, never by exit code alone (KTD4).
- R7. `--dry` prints the plan only: resolved hosts, reachability, the exact command, and hosts that would be skipped. It creates no sessions and writes no run records (a dry-run is not a run).
- R8. Safety: refuse an empty command; without `--dry`, show the exact command and host list and require `--yes` or an interactive confirm (non-tty without `--yes` refuses, exit 64); never place secrets on argv; cap output (keep tail, `truncated=true`); sanitise host labels and any text echoed to the terminal.
- R9. Sessions the tool created are killed after capture, on timeout, on error, and on SIGINT/SIGTERM, unless `--keep-panes` (then they are listed in the summary and records).
- R10. Results: append-only JSONL under `~/.local/state/rex-fleet/`, one line per host event plus run start/finish; captured output as separate files referenced by `output_ref`. Format in "Ledger-ingest format".
- R11. Summary table to stdout. Exit codes: 0 all ok, 1 any failed, 2 any unreachable or timeout (2 wins over 1), 64 usage/safety refusal, 70 internal error.
- R12. A 409 `conflict` at a server's session/block cap is a distinct per-host error (`error_kind: cap`) and stops further spawning on that host.

### Key Decisions

- **Rex CLI is the transport, not a library or SSH.** Governs R1-R5. Rex's own Tailscale support is the transport; there is no SSH layer in scope.
- **IDs, never labels.** Governs R1, R9. Duplicate session labels are allowed and make label targets ambiguous (OBSERVED).
- **Dry-run writes nothing.** Governs R7. Conservative: no phantom records in the ledger.

### Scope Boundaries

In v0: `run` only; text output; single command per invocation; no stdin; no file transfer; no retries.

Deferred (design only, in DESIGN.md): one labelled pane per host streamed live; a fleet ops dashboard (see Open Questions); `fleet status`/`fleet show <run_id>`; ledger-side ingestion code (lives in rex-ledger, which is in progress with a non-final schema).

Outside the product: SSH fallback, generic parallel-ssh, running on non-Rex machines, secrets distribution.

### Outstanding Questions

See "Open Questions" below. None blocks v0.

## Planning Contract

### Key Technical Decisions

- **KTD1. Rust, single binary.** Matches the user's `~/Code/rex-rune/tui` (edition 2024, toolchain pinned through `mise.toml`, `anyhow`, `serde`, `serde_json`, `clap` derive). Crates: `clap`, `tokio` (process, time, signal, sync, rt-multi-thread), `serde`/`serde_json`, `anyhow`, `comfy-table`, `directories`, `globset` (host globs), `time` or `chrono` for timestamps, `ulid`-style ids via `uuid` or a small monotonic id (pick maintained crate, no hand-rolled). Dev: `assert_cmd`, `tempfile` (pointed at `~/.cache/rex-fleet/tmp`, never `/tmp`). Go is acceptable per the brief but not chosen: no reason to depart from the rex-rune stack. No hand-rolled arg parsing or JSON.
- **KTD2. Records are JSONL v1, ledger-shaped.** Same conventions as rex-ledger's `docs/DESIGN.md` data format (version field `v`, `kind`, readers ignore unknown fields and kinds, per-day files, one atomic `O_APPEND` write per line, lines under 4 KiB). Output bodies are separate files so lines stay small.
- **KTD3. A thin `RexClient` wrapper spawns `rex` as a subprocess** with an argv list (never a shell string), always `--timeout` set per call and `--autostart=false` (as abacus's read-only adapter does, `~/Code/abacus/internal/rex/argv.go`, so a fleet run can never start a server on a host). Environment is scrubbed down to what rex needs. The `rex` binary path is overridable (`FLEET_REX_BIN`) so tests can substitute a shim.
- **KTD4. Classification table** (rex wait semantics, DOCS l.6763-6790, OBSERVED):

  | `wait --json` stdout | stderr | rc | state |
  |---|---|---|---|
  | `{"exit_code":0}` | any | 0 | ok |
  | `{"exit_code":N,...}` N>0 | `exit status N` | N | failed (exit_code N) |
  | none | `wait timed out after` | 1 | timeout (kill session) |
  | none | `block ... closed` | 1 | failed, `error_kind: closed` (killed externally) |
  | none | other / spawn failure / connection error | any | failed, `error_kind: transport`, stderr first line sanitised |

  A command that itself exits 1 prints the JSON, so it is not confused with a timeout.
- **KTD5. User command is wrapped as `bash -c SCRIPT`.** The COMMAND after `new --` is exec'd directly, not through a shell (OBSERVED: `echo a; false` as one string gives 127). CLI form: `fleet run -- bash -c 'script'` or `fleet run -- prog arg ...`; both pass through as an argv list to `rex new` unchanged (argv preserved exactly, OBSERVED). A single argument containing whitespace and no further args is treated as a script and wrapped as `bash -c`; this is documented, and `--dry` shows the exact argv. Requires `bash` on the target (UNTESTED on the remote hosts; trial checks it).
- **KTD6. Reachability is gated by one `rex hosts check --json`** (DOCS l.7333: concurrent, each up to `--timeout`, command succeeds whatever it finds; statuses `reachable`, `not reachable from here`, `down`). The check gets its own `--timeout` (default 5s, `--check-timeout`). Parser tolerates unknown fields and unknown statuses (anything not clearly reachable counts as unreachable). The per-host JSON field names were NOT OBSERVED (host list empty here), so the parser is built against a documented fixture plus a fallback to text mode (see U3, Open Question OQ2).
- **KTD7. Output capture:** `rex -S L capture -s S -b B --trim --unwrap` (text format strips ANSI, `--unwrap` joins wrapped rows, OBSERVED). Capture has no size flag and scrollback drops the oldest lines silently (OBSERVED ~95,714 lines kept of 200,000; DOCS ~64 MiB). Fleet reads capture stdout with a hard read cap (default `--max-output 1MiB`), keeps the tail, sets `truncated=true`, and records `scrollback_possibly_dropped` when the captured line count approaches the ~100k limit. Stdout and stderr of the command are merged (OBSERVED). Full-screen programs show only the current screen (DOCS l.2270). Users are told to redirect long output to a file in the command.
- **KTD8. Lifecycle and cleanup** use a per-run registry of created `(host, session_id)` pairs (inserted immediately after `new --json` returns). A `Drop`-safe cleanup task and a signal handler (tokio `ctrl_c` and SIGTERM) kill everything in the registry with a short timeout per kill and bounded concurrency, then write `host_event` records with `state` unchanged plus `cleanup`, then `run_finish` with `interrupted: true`, exit 130. Kill failure is recorded (`kill_error`), not fatal. `rex kill` of a bad id returns rc 3 (OBSERVED), treated as already gone.
- **KTD9. Secrets:** the command's argv is visible in `ps` on the target and in the Rex wrapper (spike note), and is also written to run records. Mitigations: refuse flags/args that match obvious secret patterns when `--strict-secrets` (default on): `--env`/`stdin` options are not offered; a heuristic (`KEY=...`, `token`, `password`, `Bearer`, long base64/hex) warns loudly in the confirm screen and refuses without `--yes`. Run records store the command with the same truncation as the ledger (2000 bytes). Documentation says: put secrets in a file on the host, not on argv.
- **KTD10. Sanitisation:** host labels are validated against `^[A-Za-z0-9._-]{1,63}$` for use as filenames and `-S` values (reuse the abacus rule, `core.ValidHandoffHost` style, as a Rust port), otherwise the host is `skipped` with `error_kind: invalid_label` and a sanitised display label. All text echoed to the terminal (stderr snippets, command, output previews, labels) passes a filter that strips ESC/C0/C1 controls and OSC sequences and escapes the rest as `\xNN`; stored output files keep raw captured text (already ANSI-stripped by capture) since they are data, but are written with mode 0600.
- **KTD11. Session label** for created sessions: `fleet-<run_id8>` (informational only; never used for targeting).
- **KTD12. Testing against the local server only** (see Verification Contract). The CLI takes `--rex-server-override`-style hidden test hooks only through env vars (`FLEET_REX_BIN`, `FLEET_HOSTS_JSON` is NOT added; the fake `rex` shim covers the hosts list instead).

### High-Level Technical Design

```
fleet run
  parse + safety (empty cmd, secrets heuristic, label sanitise)
  hosts list --json  ->  select (globs/labels)  ->  hosts check --json
        |                                              |
   skipped/unknown                          unreachable -> record(unreachable)
                                                   |
                                         reachable set
  dry? -> print plan, exit 0
  confirm (--yes | tty prompt)
  run_start record
  fan-out (semaphore = --parallel), per host:
     new --json --keep-open -- bash -c SCRIPT   -> registry.add(session)
     wait -s S B --for T --json                  -> classify (KTD4)
     capture -s S -b B --trim --unwrap           -> cap, write output file
     kill S (unless --keep-panes)                -> registry.remove
     host_event record
  SIGINT/SIGTERM anywhere -> kill registry -> run_finish(interrupted)
  run_finish record, summary table, exit code
```

Per-host timing: `duration_ms` runs from just before `new` to just after `wait` returns (capture and kill are not counted). All rex calls take `--timeout` from `min(--call-timeout 10s, remaining budget)`; the wait uses `--for` = `--timeout`, plus a process-level guard of `--for + 5s`.

### Ledger-ingest format

Directory: `$REX_FLEET_DIR`, default `${XDG_STATE_HOME:-~/.local/state}/rex-fleet/` (via `directories`). Layout:

```
runs/2026-11-24.jsonl          run_start, host_event, run_finish (append-only, per local day of the event)
out/<run_id>/<host>.txt        captured output (mode 0600), referenced by output_ref
```

`output_ref` is a path relative to the state dir (`out/<run_id>/<host>.txt`), so the directory can be moved or synced. Hosts with no output have `output_ref: null`. Common fields on every line: `v` (1), `kind`, `ts` (epoch ms), `run_id`, `source: "rex-fleet"`, `host_machine` (this machine's hostname, the ledger's `host`).

`run_start`:

```json
{"v":1,"kind":"run_start","source":"rex-fleet","ts":1795499300000,"run_id":"01JD...","host_machine":"host-1","user":"alice",
 "cmd":["bash","-c","uptime"],"cmd_trunc":false,"hosts_selected":["a","b","c"],"parallel":8,"timeout_ms":60000,"keep_panes":false,"fleet_version":"0.1.0"}
```

`host_event` (one per host terminal state; extra non-terminal events, `spawned` and `cleaned_up`, use the same kind with `event` set):

```json
{"v":1,"kind":"host_event","source":"rex-fleet","ts":1795499304210,"run_id":"01JD...","event":"finished",
 "host":"a","state":"ok","exit_code":0,"duration_ms":3980,"output_ref":"out/01JD.../a.txt","output_bytes":412,"truncated":false,
 "error":null,"error_kind":null,"session":"session:...","block":"block:...","killed":true}
```

`run_finish`:

```json
{"v":1,"kind":"run_finish","source":"rex-fleet","ts":1795499310000,"run_id":"01JD...","duration_ms":10000,
 "counts":{"ok":2,"failed":1,"unreachable":0,"timeout":0,"skipped":0},"exit":1,"interrupted":false}
```

State semantics: `ok` exit 0; `failed` nonzero exit or transport/closed/cap error; `unreachable` dropped by the check; `timeout` wait deadline; `skipped` invalid label, `--dry` never writes these, or host excluded after a cap/abort. `exit_code` is null unless the child's exit status is known. `error` is a sanitised single line under 300 chars.

Ledger mapping (for the ledger side to implement; rex-ledger's schema is not final): each terminal `host_event` maps to one rex-ledger `command` record (`docs/DESIGN.md` data format v1, `~/Code/rex-ledger/docs/DESIGN.md`) with: `kind:"command"`, `id:"fleet.<run_id>.<host>"`, `ts` = event start (`ts - duration_ms`), `dur_ms`=`duration_ms`, `exit`=`exit_code` (null for non-run states), `cmd`=shell-quoted argv (2000-byte cut, `trunc`), `cwd`=null, `host`=`host` (the remote machine), `user`=run `user`, `shell`="bash", `session`/`block` from the event, `actor`="agent" with `actor_src`="rex-fleet", plus the extras `fleet_run`, `state`, `output_ref` (ignored by readers that do not know them, per the ledger's rule). A ledger `snippet` record can be derived from the tail 4000 bytes of the referenced output file. Compatibility rules we commit to: never change the meaning of an existing field, add only; bump `v` for breaking changes; unknown `kind` values are skipped by readers; every line is a single `write(2)` to an `O_APPEND` fd, under 4 KiB (long `cmd`/`error` truncated first); day files rotate by local date.

### Assumptions

- `rex` (0.1.0-preview.22 or newer, api rev 19) is on `PATH` on this machine; the remote hosts run a compatible Rex server (UNTESTED).
- Hosts in `rex hosts list --json` are addressable with `rex -S LABEL`; the label is the `-S` value (DOCS: `-S` takes a label or address). UNTESTED remotely.
- `bash` exists on target hosts.

### Risks and Dependencies

- Rex is preview software; flags may change. Mitigation: the wrapper is the only place that builds rex argv, with a `rex --version`/api-rev check printed in `--dry` and recorded in `run_start`; a mismatch is a warning, not a refusal.
- `hosts check --json` shape is unobserved: see OQ2, mitigated by tolerant parsing and the manual trial.
- A wait that outlives the guard, a hung `rex` process: every spawned child is wrapped in a timeout and killed (`kill_on_drop`).
- Leaked sessions consume a host's 64-session default (DOCS l.6906-6909); cleanup is a requirement with a test.
- Command echoes: `ps` on the target exposes argv (see KTD9).

## Implementation Units

Sequence: U1 -> U2 -> U3 -> U4 -> U5 -> U6 -> U7 -> U8 -> U9 -> U10 -> U11 -> U12. All in one repo, one PR-equivalent (local commits only).

### U1. Scaffold and toolchain

- **Goal:** compiling skeleton that builds on SSD only.
- **Requirements:** R11 (exit code scaffolding).
- **Files:** `Cargo.toml`, `mise.toml` (rust pinned like rex-rune: `rust = { version = "1.96.1", components = "clippy,rustfmt" }`; tasks `build`, `test`, `lint`), `src/main.rs`, `src/cli.rs`, `.gitignore`, `rust-toolchain` not used (mise owns it), `.cargo/config.toml` setting `target-dir` to `~/.cache/rex-fleet/target` is NOT committed; instead `mise.toml [env]` sets `CARGO_TARGET_DIR` and `TMPDIR` to `~/.cache/rex-fleet/...`.
- **Approach:** clap derive `fleet run` with all flags; help text lists exit codes; edition 2024.
- **Test scenarios:** `fleet --help` and `fleet run --help` snapshot via `assert_cmd`; `run` with empty command exits 64.
- **Verification:** `mise run build` and `mise run test` succeed in the background.

### U2. Rex client wrapper

- **Goal:** one module that runs rex subprocesses safely.
- **Requirements:** R3, R5, R9.
- **Files:** `src/rex.rs`, `src/sanitize.rs`.
- **Approach:** `RexClient { bin, global_timeout }` with `hosts_list()`, `hosts_check(labels)`, `new(host, label, argv) -> {session_id, block_id}`, `wait(host, s, b, for)`, `capture(host, s, b)`, `kill(host, s)`, `version()`. Each builds the argv list: `[-S host] --timeout T --autostart=false <subcommand> ...` (DOCS CLI reference, global options). Output read with a byte cap; child killed on drop; stderr first line sanitised. Citations in code comments to DOCS lines (`new` l.5889-5959 region, `wait` l.6763, `hosts check` l.7333, caps l.6906).
- **Test scenarios:** argv construction table test (never a shell, host label placed after `-S` only after validation); timeout kills a hung fake child; huge stdout is truncated at the cap; `new --json` parse of the OBSERVED shape and tolerance of extra fields.
- **Verification:** unit tests; `cargo clippy -D warnings`.

### U3. Hosts list and check parsing

- **Goal:** turn Rex output into a host plan.
- **Requirements:** R2, R3.
- **Files:** `src/hosts.rs`, `tests/fixtures/hosts_list.json`, `tests/fixtures/hosts_check_*.json`.
- **Approach:** serde structs with `#[serde(default)]` and no `deny_unknown_fields`. `hosts list` shape OBSERVED: `{home:{label,endpoint,this_machine,reached},hosts:[],warnings:[]}`; per-host fields from `rex api describe hosts.list` (`id`, `endpoints[]`, `host_id`, `icon`, `added_from`) plus `label` probed. `hosts check` per-host fields UNTESTED: parse `label|host|id` and `status|state|reachable` defensively; statuses per DOCS l.7333 (`reachable`, `not reachable from here`, `down`); anything else is unreachable with the raw status kept as the detail. If the JSON cannot be parsed, fail closed: every selected host is `unreachable` with `error_kind: check_unparsed` (the run never executes blind) and a loud message points to OQ2.
- **Test scenarios:** glob and label selection; unknown selector error; label sanitisation to `skipped`; fixtures for reachable/not reachable/down/unknown-field/extra-status; empty host list (this machine's actual case) gives a clear "no hosts" message and exit 0 for dry-run, 64 for a real run; garbage JSON fails closed.
- **Verification:** unit tests plus the fake-rex integration case (U9).

### U4. Executor and classifier

- **Goal:** the per-host run with bounded concurrency.
- **Requirements:** R1, R4, R5, R6, R12.
- **Files:** `src/exec.rs`, `src/classify.rs`.
- **Approach:** `tokio::sync::Semaphore(--parallel)`, one task per host; steps as in the design; classification per KTD4 as a pure function `classify(stdout_json, stderr, rc) -> Outcome` so it is table-tested. A 409 `conflict` text in `new` stderr (`server already has its maximum of`, `limit reached`) gives `error_kind: cap` and the host is not retried. A `new` failure never leaves a session registered. Timeout path: kill, then record. Per-host panics are caught and recorded (`error_kind: internal`).
- **Test scenarios:** every row of the KTD4 table; exit code mod 256 and exit 7 / 0 cases; command exiting 1 vs timeout (the ambiguity found in the spike); closed block; cap error text from both OBSERVED messages; concurrency never exceeds `--parallel` (counter in the shim).
- **Verification:** unit tests plus U9 integration.

### U5. Records and output store

- **Goal:** ledger-shaped append-only writer.
- **Requirements:** R10.
- **Files:** `src/records.rs`, `src/store.rs`.
- **Approach:** serde structs for the three kinds plus `event`; a writer that serialises the line, enforces the 4 KiB cap by truncating `cmd`/`error` first, and does a single `write` on an `O_APPEND` file (create dirs 0700, files 0600). Output file written via write-to-temp-in-same-dir and rename, under `out/<run_id>/`. Output capture cap and tail logic (KTD7) live in `store.rs`. Run id: time-sortable unique id from a maintained crate.
- **Test scenarios:** line never exceeds 4 KiB with hostile `cmd`; concurrent writers (many tasks) produce only whole valid lines; day rotation by injected clock; `output_ref` resolves; tail-keep and `truncated=true`; unknown fields are ignored by a reader test that mimics the ledger; permissions 0600/0700.
- **Verification:** unit tests.

### U6. Safety

- **Goal:** the guard rails before anything runs.
- **Requirements:** R7, R8.
- **Files:** `src/safety.rs`, `src/confirm.rs`.
- **Approach:** empty-command refusal (including all-whitespace); secrets heuristic (KTD9); confirm screen prints the sanitised exact argv and host list; `--yes` bypasses the prompt only; no tty and no `--yes` exits 64; `--dry` never prompts. All terminal-bound text goes through `sanitize`.
- **Test scenarios:** empty, whitespace-only, and `--` with nothing; control characters and OSC in command, labels, and remote stderr are neutralised in stdout/stderr; non-tty refusal; `--yes` skips prompt; secret-looking argv triggers the warning/refusal.
- **Verification:** unit tests plus assert_cmd tests.

### U7. Dry-run, summary table, exit codes

- **Goal:** the user-facing output.
- **Requirements:** R7, R11.
- **Files:** `src/plan.rs`, `src/summary.rs`.
- **Approach:** `--dry` prints resolved hosts, reachability, exact argv, hosts that would be skipped (with reason), caps in effect, and the rex version; exits 0 (64 on usage errors). Summary table (`comfy-table`): host, state, exit, duration, output bytes/truncated, error (one line, sanitised), plus a footer with counts and the output directory. Exit code: 2 if any unreachable/timeout, else 1 if any failed, else 0.
- **Test scenarios:** exit-code matrix (all ok; one failed; one unreachable; failed plus timeout gives 2; all skipped gives... see OQ7); table with wide/hostile cells; dry-run creates no files and no sessions (fake-rex call log shows only `hosts list`/`hosts check`/`version`).
- **Verification:** snapshot tests.

### U8. SIGINT and cleanup

- **Goal:** no leaked sessions.
- **Requirements:** R9.
- **Files:** `src/cleanup.rs`, changes in `src/exec.rs`.
- **Approach:** registry (KTD8); first SIGINT/SIGTERM starts cleanup and stops new spawns; second SIGINT exits immediately with 130 after a best-effort synchronous kill attempt; the cleanup ordering and `run_finish(interrupted)` are in the happy path of the handler, not in a `Drop` only. Also runs on error paths and timeouts.
- **Test scenarios:** spawn `fleet` against the isolated local server with `sleep 300`, send SIGINT, assert `rex ls` on that server shows zero fleet sessions and `run_finish.interrupted` is true; SIGTERM variant; double SIGINT; kill failure recorded.
- **Verification:** integration test in U9 harness.

### U9. Test harness against the local server

- **Goal:** whole-path tests with no remote host.
- **Requirements:** all.
- **Files:** `tests/harness/mod.rs` (isolated server fixture), `tests/e2e_*.rs`, `tests/shim/fake-rex` (a small script or Rust bin, selected by `FLEET_REX_BIN`), `tests/README.md`.
- **Approach:** see "Test strategy" in the Verification Contract.
- **Verification:** `mise run test` (backgrounded) green; `mise run test:e2e` green when `rex` is installed, skipped with a clear message otherwise.

### U10. Documentation

- **Goal:** honest docs aligned with the libraries and Rex docs.
- **Requirements:** user requirement on docs alignment.
- **Files:** `README.md`, `docs/DESIGN.md`.
- **Approach:** README: what it is, install via mise, usage, exit codes, safety rules, state directory, ledger format summary, and a section "UNTESTED" listing the remote path, hosts-check JSON shape, real latency, and Tailscale execution. DESIGN.md: architecture, the KTD table, the classification table, cap behaviour, SIGINT design, "Later (design only)" for live per-host panes (one labelled pane per host via `rex split`/`new --window` and `rex events -s` for block events) and for a fleet-ops dashboard, and a "Prior art and libraries" section: rexboard (`rexboard-snapshot.lua`: adopted idea of per-host tolerant `pcall` snapshots, rejected as a base because it is a Lua config-side dashboard and `rex.servers()` is client-dependent), rex-agents `remote.lua` (adopted: fresh connection per poll and skip-list for recently failed hosts, as a possible later `--skip-recent`; rejected: Lua `rex do` transport, since config actions time out at 30s), grikomsn `universe` fleet skill (adopted: dedupe by machine, inventory-first, never fan out probes that can hang on a login URL, kill only own sessions; rejected: ssh-first transport and its inventory file), pyinfra, ClusterShell, GNU parallel (rejected for Rex hosts because they speak SSH and Rex hosts are reached over Rex's Tailscale transport; delegable for semantics: `--dry` plan-first like pyinfra's `--dry`, node-set globbing like ClusterShell's `-w`, bounded `-j` and output grouping like parallel's `-j`/`--group`). Every rex command cited with its Rex docs section/line.
- **Test scenarios:** a docs-lint step greps that each rex subcommand named in DESIGN.md has a `(docs: ...)` cite and that README has an UNTESTED section.
- **Verification:** the lint test passes.

### U11. Simplify and review pass

- **Goal:** quality gates required by the user.
- **Files:** whole tree.
- **Approach:** run `compound-engineering:ce-simplify-code`, then `compound-engineering:ce-code-review`, fix real findings, then `compound-engineering:ce-compound` only if a wrong belief was corrected. Commit locally; no push or PR.
- **Verification:** clippy, fmt, tests green after each pass.

### U12. MANUAL ONE-HOST TRIAL (for the user; not run by any agent)

**Marked MANUAL. REMOTE PATH UNTESTED until this is done.** Agents must not run this; it creates one session on one real machine.

1. Build and note `fleet --version`.
2. Read-only: `rex hosts list --json` and `rex hosts check --json`. Save the raw `hosts check --json` output into `tests/fixtures/hosts_check_real.json` (redact hostnames) so the parser fixture matches reality (resolves OQ2). Note how long `check` takes with one host down if you have one (resolves OQ3).
3. Dry run: `fleet run --dry --hosts <one-label> -- bash -c 'uname -n; echo ok'`. Confirm the plan lists exactly one host, reachable.
4. Real run on that one harmless host: `fleet run --hosts <one-label> --timeout 30s -- bash -c 'uname -n; echo ok'`. Confirm the summary says `ok`, exit 0, and `rex -S <label> ls` shows no leftover fleet session.
5. Failure and timeout: `-- bash -c 'exit 3'` (expect `failed`, exit 1) then `--timeout 3s -- bash -c 'sleep 30'` (expect `timeout`, exit 2, session gone).
6. Unreachable: turn Tailscale off on that host (or use a stopped host) and rerun the dry run (expect `unreachable`, no hang beyond `--check-timeout`).
7. SIGINT: start `-- bash -c 'sleep 120'`, press Ctrl-C, confirm the session is gone on the host.
8. Check `~/.local/state/rex-fleet/runs/<today>.jsonl` has run_start, host_event, run_finish and the `out/<run_id>/<host>.txt` file exists.
9. Only then widen to several hosts.

## Verification Contract

Commands (all through mise; run in the background; `TMPDIR=~/.cache/rex-fleet/tmp`, `CARGO_TARGET_DIR=~/.cache/rex-fleet/target`; never `/tmp`):

- `mise run lint` (cargo fmt --check, cargo clippy --all-targets -- -D warnings)
- `mise run test` (unit and fixture tests, no rex needed)
- `mise run test:e2e` (needs `rex` on PATH; starts and stops the isolated server)

### Test strategy: the whole path against the LOCAL server

The spike showed `rex -S unix:///run/user/1000/rex/server.sock` works against the local server, and a second isolated server is easy. The suite therefore runs the real `fleet` binary against real Rex servers on this machine, and uses a shim only where this machine cannot produce the data (an empty host list).

1. **Isolated server fixture** (`tests/harness`): per test (or per suite) create `~/.cache/rex-fleet/e2e/<n>/` and start `rex server run --listen unix://$DIR/s.sock --state-dir $DIR/state --config $DIR/empty.lua --restore=false --max-sessions N --max-blocks M` in the background; wait until `rex -S unix://$DIR/s.sock whoami` answers; on teardown (including panic, via a guard) run `rex -S unix://... server stop` and delete the directory. The live server is never targeted, so no live window is touched; any session created is on the throwaway server. If the live server must be used, sessions are labelled `spike-rex-fleet` and destroyed.
2. **Fake hosts through a shim.** Because `rex hosts list` here has no hosts, `tests/shim/fake-rex` (selected via `FLEET_REX_BIN`) answers `hosts list --json` and `hosts check --json` from fixtures and forwards every other subcommand to the real `rex`, rewriting `-S <logical-label>` to `-S unix://<socket>` using a map (several logical labels may map to the same socket, or to several isolated servers started with extra `--listen` sockets, to test real fan-out and per-server caps). The shim logs every call (argv, host) to a file so tests assert what was and was not called (for example: dry-run makes no `new`; an unreachable host gets no call beyond the check).
3. **Scenarios** (each asserts records, summary, exit code, and that `rex ls` on the server shows no fleet sessions afterwards unless `--keep-panes`):
   - all ok across 4 logical hosts, `--parallel 2` (shim counts max concurrency <= 2)
   - one command fails (`exit 7`): `failed`, `exit_code 7`, exit 1
   - command exits 1 versus a wait timeout (`--timeout 2s`, `sleep 30`): `failed` vs `timeout`, exit 1 vs 2, session killed in the timeout case
   - unreachable host from the fixture (`not reachable from here`, `down`): record without any spawn; the run does not wait (assert wall time well below the check timeout); one dead host and others still `ok`, exit 2
   - garbage `hosts check` output: all hosts fail closed
   - cap: isolated server with `--max-sessions 2`, one logical host mapped to it, a run that needs three sequential spawns on that host with `--keep-panes` first to occupy slots: the third reports `error_kind: cap` (409 text), spawning on that host stops, other hosts continue
   - block cap with `--max-blocks` small: the `initial_windows[0]: limit reached` form is classified as cap
   - ANSI, wrapped, and large output: `printf '\e[31mred\e[0m'` is captured plain; a 300-char line is unwrapped to one line; `seq 1 200000` is capped to the configured tail with `truncated=true`; a multi-MB single line is capped and flagged; hostile output containing ESC and OSC is neutral in the terminal table
   - SIGINT and SIGTERM mid-run: zero leftover sessions, `run_finish.interrupted`, exit 130; double SIGINT
   - `--keep-panes`: sessions remain, are listed, and the test kills them in teardown
   - empty command, whitespace command, no `--yes` without a tty, `--dry` with no tty, secrets heuristic
   - duplicate session labels on the server never confuse targeting (pre-create two sessions labelled `fleet-xxxx`; the run still works by ID)
   - state directory contents: valid JSONL, every line under 4 KiB, `output_ref` resolves, a reader that ignores unknown fields parses all lines, file modes
4. **Not covered, therefore UNTESTED:** anything over Tailscale, real `hosts check` JSON field names and latency, remote `bash` availability, real remote permission and auth failures, `--autostart=false` behaviour against a remote with no server. These are the focus of U12.

## Definition of Done

Global:

- Every R1-R12 is covered by at least one passing test (the e2e list above) or is explicitly listed as UNTESTED in the README.
- `mise run lint`, `mise run test`, `mise run test:e2e` green; build output only under `~/.cache/rex-fleet`; no file created under `/tmp`.
- README has the UNTESTED section; DESIGN.md has "Prior art and libraries" and every rex command it names cites the Rex docs section or line.
- The ledger-ingest format in this plan matches what the writer emits (a test round-trips a sample through a ledger-like reader).
- No dead-end or experimental code left in the diff; no remote, push, PR, or LICENSE.
- Commits are small and logical, Gitmoji subjects, each ending with `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
- The manual trial (U12) is documented in the README and clearly marked as not yet run.

Per unit: the unit's test scenarios pass and its verification command is green.

## Open Questions

Each has a conservative default chosen; none blocks v0 (deferred).

- **OQ1. Is the "fleet ops dashboard" (an agent dashboard, different from Rex's native notifications) the same thing as this runner?** Unknown. The user's wording suggests a view of what agents and commands are running across machines, which overlaps rex-agents/rexboard rather than a command runner. Default: treat the dashboard as design-only (DESIGN.md "Later") and build the runner now; records are shaped so a dashboard or the ledger can read them later.
- **OQ2. Exact JSON shape of `rex hosts check --json` per host.** NOT OBSERVED (no hosts configured here). Default: tolerant parser plus fail-closed (treat unparsable as unreachable) and a fixture to be replaced by real output in U12.
- **OQ3. Real `hosts check` latency against down hosts.** Docs say up to `--timeout` (default 10s), all concurrent. Default: `--check-timeout 5s`; revisit after the trial.
- **OQ4. Does the user's real fleet live on another machine (the home server or other devices) that has the host list?** This machine's list is empty. Default: `fleet` takes hosts from whichever local Rex it runs next to; add a `--via LABEL`/inventory option only if asked.
- **OQ5. Should the ledger ingest `fleet` records directly, or should `fleet` also write ledger `command` records itself?** Default: fleet writes only its own JSONL (not the ledger's directory), and the ledger imports through the mapping above; this avoids coupling to a non-final schema.
- **OQ6. Output cap default.** Default 1 MiB per host, tail kept; adjustable by `--max-output`.
- **OQ7. Exit code when every host is `skipped`.** Default 64 (nothing ran) with a message; revisit.
- **OQ8. Confirm prompt on non-tty.** Default: refuse without `--yes`.
- **OQ9. Should commands run through `bash -c` always, or support other shells?** Default: `bash -c` only; `--shell` is a possible later flag. Hosts without bash will show `failed` with a clear error.
- **OQ10. Secrets handling beyond a heuristic** (for example reading a command from a file or env var name list). Default: heuristic warning/refusal only; no secret forwarding feature in v0.
- **OQ11. Does `rex -S LABEL` accept the label printed by `hosts list` for every host, and do remote servers need `--autostart` for first contact?** UNTESTED. Default: `--autostart=false` always; failure shows as `failed` with a transport error.

## Sources and Research

- Spike notes `~/.cache/rex-fleet/spike.md` (OBSERVED facts above).
- Rex docs `~/.cache/rex-docs/llms-full.txt`: CLI reference (about l.5882-7380), `--keep-open` l.2218, capture on full-screen apps l.2270, wait guide l.2285-2301 and l.2354-2357, `rex wait` l.6763-6786, server caps l.6906-6909, `hosts check` l.7333.
- Fleet research `~/.cache/fleet-research/` (rexboard-snapshot.lua, rexagents-remote.lua, universe-fleet.md, rune-relay.md).
- Conventions: `~/Code/rex-rune/tui/Cargo.toml` and `mise.toml`; abacus read-only adapter `~/Code/abacus/internal/rex/argv.go` (`--autostart=false`, host validation, argv-only construction).
- Ledger format: `~/Code/rex-ledger/docs/DESIGN.md` (data format version 1).

## Planning process notes

This plan was produced unattended in one pass. The skill's optional steps (subagent research dispatch, confidence deepening, `ce-doc-review`, the interactive handoff menu) were not run; the plan was composed from the spike results and the files named above. Run `ce-doc-review` on this file before or during `ce-work` if a second look is wanted.
