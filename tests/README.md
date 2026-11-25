# Tests

- `mise run test`: unit tests in `src/`, `tests/cli.rs` (help and argument handling, no Rex needed) and `tests/docs.rs` (README and DESIGN lint).
- `mise run test:e2e`: `tests/e2e.rs`, the real `fleet` binary against the real `rex` CLI. Skips with a message when `rex` is not on `PATH`.

## How the end-to-end tests stay safe

- `tests/common/mod.rs` starts throwaway Rex servers under `~/.cache/rex-fleet/e2e/` (`rex server run --listen unix://... --restore=false`, optional `--max-sessions` and `--max-blocks`), and stops them and deletes the directory on drop. The live Rex server is never targeted, and no remote host is ever touched.
- The test setup has no Rex hosts, so `tests/shim/fake-rex` (selected with `FLEET_REX_BIN`) answers `rex hosts list` and `rex hosts check` from fixture files and rewrites `-S LABEL` to a local test server's socket (`FLEET_SHIM_MAP`). Every other call goes to the real `rex`. It logs each call to `FLEET_SHIM_CALLS`, which is how tests assert what was and was not called (a dry run makes no `new`; an unreachable host gets no call).
- Sessions created by the tests are labelled `fleet-test` and live only on those isolated servers.

## Fixtures

`fixtures/hosts_list_empty.json` is real output from a machine with no Rex hosts. `fixtures/hosts_list.json` has invented host rows (see its `_note`): the per-host fields follow `rex api describe hosts.list`, the wrapper was seen only for an empty list. `fixtures/hosts_check_mixed.json` is an invented shape (see its `_note`): the per-host fields of `rex hosts check --json` were never observed. Replace it with `hosts_check_real.json` after the manual trial in the README.
