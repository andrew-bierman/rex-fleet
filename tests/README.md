# Tests

- `mise run test`: unit tests in `src/`, `tests/cli.rs` (help and argument handling, no Rex needed), `tests/safety.rs` (the secrets refusal, no Rex needed), `tests/stub_e2e.rs` (whole runs against a scripted stand-in for `rex`, no Rex needed), `tests/canary.rs` (`--canary`, the same way), `tests/retry.rs` (`--retry`, the same way), `tests/history.rs` (`fleet status` and `fleet show` over records from such runs) and `tests/docs.rs` (README and DESIGN lint).
- `mise run test:lua`: `tests/lua/setup_test.lua`, the Amber shim (needs `luajit`, no Rex).
- `mise run test:e2e` (`scripts/e2e`): everything that needs `rex` on `PATH`. It fails when `rex` is missing.
  - `tests/e2e.rs`: real `fleet` and `rex` with fixture host lists, for failures a healthy server will not produce. Run alone with `cargo test`, it skips with a message when `rex` is missing.
  - `tests/e2e_rex.py`: no shim. A real host registry, `rex config check`, `rex actions`, `rex do`, `fleet` typed into a split pane, and the confirmation prompt and Ctrl-C on a real terminal.
  - `tests/amber-readme-e2e.py`: the README's Amber snippet, verbatim, installing this checkout. Needs network for Amber itself.

## How the end-to-end tests stay safe

- `rex hosts add` ignores `--server`, `REX_SERVER` and `XDG_RUNTIME_DIR`. It writes to the
  home server that `REX_RUNTIME_DIR` selects, which without that variable is your own.
  `tests/e2e_rex.py` sets it and asks Rex where its home is before it adds a host. Keep both.
- Each test creates a private directory under `$HOME/.cache/rex-e2e` by default. Set
  `REX_FLEET_TEST_TMPDIR` to another existing short SSD path. Paths in `/tmp` are refused.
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

- `tests/fixtures/scripted-rex` has no server at all. Its sessions are directories in the
  test's own scratch directory under Cargo's target dir, and a test replaces single calls
  with shell snippets to hang, fail or flood on demand. `tests/stub_e2e.rs` uses it for
  the failures a real server will not produce on request: a hung call with a child
  process, a signal before any session exists, a closed stderr, two labels on one server.

## Fixtures

`fixtures/hosts_list_empty.json` records an empty Rex registry. `fixtures/hosts_list_registry.json` reproduces the nested shape observed during a one-host trial with synthetic host details. `fixtures/hosts_list.json` exercises flat rows from the Rex API schema. `fixtures/hosts_check_mixed.json` covers synthetic reachable and failure statuses.
