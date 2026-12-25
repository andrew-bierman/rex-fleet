# Tests

- `mise run test`: unit tests in `src/`, `tests/cli.rs` (help and argument handling, no Rex needed), `tests/safety.rs` (the secrets refusal, no Rex needed) and `tests/docs.rs` (README and DESIGN lint).
- `mise run test:e2e`: `tests/e2e.rs`, the real `fleet` binary against the real `rex` CLI. Skips with a message when `rex` is not on `PATH`.

## How the end-to-end tests stay safe

- Each test creates a private directory under `/tmp` by default. Set
  `REX_FLEET_TEST_TMPDIR` to an existing short SSD path such as `$HOME/.cache/rxf`.
  `mise run test:e2e` defaults it to `$HOME/.cache/rex-e2e`; `scripts/e2e` sets it to `$TMPDIR` (same default).
  Use an absolute UTF-8 path without whitespace. The harness checks the full
  socket path against the platform limit.
- Each server uses an explicit Unix socket, a fresh home, empty Rex config,
  restore disabled and Tailscale off. The harness verifies the server PID,
  socket and empty session list before use.
- `tests/shim/fake-rex` answers host discovery and checks with local fixture
  files. It forwards only mapped Unix socket paths within the private directory.
  Its version probe uses that same fixture endpoint. Unscoped calls are refused.
- The mixed-host cleanup test deliberately maps one reachable label to a missing
  private socket. It checks that both hosts have one result, the live fixture
  completes, the failed connection has no session, and the live server has no
  remaining sessions.
- The signal tests exercise cleanup of already-created fixture sessions.
  Run with `cargo test --locked -j1 --test e2e -- --test-threads=1` and Rex on PATH.

## Fixtures

`fixtures/hosts_list_empty.json` records an empty Rex registry. `fixtures/hosts_list_registry.json` reproduces the nested shape observed during a one-host trial with synthetic host details. `fixtures/hosts_list.json` exercises flat rows from the Rex API schema. `fixtures/hosts_check_mixed.json` covers synthetic reachable and failure statuses.
