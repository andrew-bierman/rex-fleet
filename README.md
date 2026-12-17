# rex-fleet

`fleet run -- COMMAND` runs one command on all your Rex hosts at once and reports `ok`, `failed`, `unreachable`, `timeout` or `skipped` for each one.

Hosts sleep, drop off the tailnet or fail, so partial failure is normal. A dead host never stalls the run, every host gets one result, and the Rex sessions `fleet` creates are cleaned up afterwards.

## Install

Needs Rex `1.0.1+` with at least one host in `rex hosts list`, `bash` on every target host, and [mise](https://mise.jdx.dev) for the Rust toolchain.

### With Amber (recommended)

Install with [Amber](https://github.com/rawnly/amber):

```sh
amber install andrew-bierman/rex-fleet
```

Add `rex-fleet` to your `~/.config/rex/init.lua` (`main = "rex_fleet"` is required):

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

Verify:

```sh
rex config check && fleet --version
```

<details>
<summary>Alternative: install.sh or manual install</summary>

```sh
curl -fsSL https://raw.githubusercontent.com/andrew-bierman/rex-fleet/main/install.sh | bash
fleet --version
```

Or clone, run `mise trust && mise install && mise run install`, and check `fleet --version`.

</details>

## Try it

```sh
fleet run --dry -- uptime        # show hosts, reachability and the exact command; runs nothing
fleet run -- uptime              # run on every host after a confirmation
fleet run --yes --hosts 'web-*,db-1' --timeout 30s -- systemctl is-active tailscaled
```

Sample summary from the end-to-end tests:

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

## Known limits

- One command per run: no stdin, file transfer, retries or per-host arguments.
- `stdout` and `stderr` are merged; very long output keeps the tail and is flagged `truncated`.
- If `fleet` is killed with `SIGKILL`, a `fleet-<random>` session can be left on a host (`rex -S HOST kill SESSION`).

Flags, exit codes, configuration and rollback: [docs/REFERENCE.md](docs/REFERENCE.md). Design, limitations and manual one-host trial: [docs/LIMITATIONS.md](docs/LIMITATIONS.md), [docs/DESIGN.md](docs/DESIGN.md). Grok Bot onboarding: [docs/grok-bot-rex.md](docs/grok-bot-rex.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
