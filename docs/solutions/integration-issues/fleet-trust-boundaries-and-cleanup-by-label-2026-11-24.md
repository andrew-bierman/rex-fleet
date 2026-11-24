---
title: Fleet first-pass blind spots - what review caught and which check holds each
module: rex-fleet
date: 2026-11-24
problem_type: integration_issue
component: tooling
severity: high
symptoms:
  - Session left on a host after a `rex new` that hung or returned unparsable JSON
  - Cap tests passed or failed depending on which host won a single semaphore permit
  - Two hosts collapsed into one result row, hiding a skipped host from the exit code
  - Host-supplied ids reached argv as flags (`--version`, `--help`)
root_cause: missing_validation
resolution_type: code_fix
tags: [rex, fan-out, cleanup, trust-boundary, docs-cites]
---

# Fleet first-pass blind spots

The first build passed its own tests, then review found nine defects that shared four causes. Each is now held by a test; this note keeps the reasoning the tests cannot.

## Causes and the check that holds each

1. **Cleanup only knows ids it was given.** `rex new` can create the session and then fail to return (guard timeout, nonzero exit, truncated JSON; the block-cap error even arrives on `new` as `initial_windows[0]: limit reached`). With `--keep-open` the orphan keeps running on the user's real host and eats the server session cap. Key recovery on a per-run label (`fleet-<random>`), list with `rex -S H ls --json`, kill only that label. Held by e2e: hang, unparsable JSON, `ls` failure (warning with manual commands), duplicate labels.
2. **Anything a remote host returns is untrusted input.** Session and block ids go into argv of later `wait`/`capture`/`kill`. Validate shape in `NewSession::parse`, then place after `--` or in `--flag=value` form. Held by unit tests and the e2e hostile-ids test, which reads the fake-rex call log.
3. **Order-dependent tests need deterministic order.** With `--parallel 1`, which task gets the permit is a scheduler race in a `JoinSet`. Take the permit in the spawning loop, in host order, before `spawn`. The cap tests also assert "exactly one ok and one cap" so they do not depend on order.
4. **Keys must be positional, not display text.** Sanitised labels can collide and hide a host; labels differing only by case collide in the lowercased reachability map. Results are keyed by index into the plan; invalid and duplicate labels become `skipped`. Skipped must not exit 0 (exit 2): a script checking `$?` must not see success for a host that never ran.

Also caught: SIGHUP (terminal close or dropped SSH) left sessions behind, so it is handled like SIGINT/SIGTERM; secret-looking args are refused without `--allow-secret-args` and redacted in `run_start.cmd`; a doc cite whose line exists is not a cite that says the claim (30 s limit cited at the section start, l.867, instead of l.886 and l.7729).

## Rex gotchas worth remembering (all OBSERVED on isolated local servers unless noted)

- `-S` selects the server; fleet always passes `--autostart=false`. Whether a remote needs `--autostart` on first contact is UNTESTED.
- Caps (64 sessions, 1024 blocks by default) are not visible in `server.status`; fleet learns of them only from a 409 on `new`. A refused block-cap `new` left no stray session.
- Capture has no size flag, a 5,000,001-byte line came back whole, and scrollback silently drops oldest lines: cap after capture, keep the tail.
- `kill` of an unknown id exits 3 "not a valid session ID": treat as already gone.
- `rex hosts check` is concurrent and bounded by `--timeout` per host; real latency against down hosts and the per-host JSON shape are UNTESTED, so the parser fails closed.
- `rex.exec` is local only and config actions die at 30 s, which is why runs use terminal blocks.

## Prevention

Before trusting a fan-out design, ask four questions: what does cleanup know if the create call dies halfway, what here came from the remote, which test depends on scheduling order, and what is keyed on display text. Docs lint (`tests/docs.rs`) now also fails when a cite beside a single `rex <command>` lands on a line that does not name it.
