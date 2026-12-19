# Rex Fleet pilot roadmap

Run the next pilot from an authenticated controller against a small roster of
maintainer-controlled Rex hosts. Use explicitly selected labels and disposable
sessions. Start with one verified reachable target, then run a mixed-host
trial with an already-unavailable registered peer. Use an authenticated source
clone and a verified release candidate. Keep Rex services, credentials and host
networking unchanged. Larger fleets and long-running commands are outside this
pilot.

## Evidence reviewed

Snapshot taken on 2026-12-10 UTC at
[main `48f6079`](https://github.com/andrew-bierman/rex-fleet/commit/48f60797bde72d431e2beedf15018d2bdda96bb6).
That revision had no tracked roadmap or plan. The GitHub snapshot at 12:23 UTC
showed zero open issues, milestones or PRs. The older roadmap request
(`rxf-so8i`) recorded a December 6 delivery target. This roadmap uses the small
authenticated pilot as its release boundary because the current inputs name
no newer target or audience.

| Source | Evidence and limit |
| --- | --- |
| [Limitations and manual trial](LIMITATIONS.md#limitations-and-what-is-untested), [design decisions](DESIGN.md#decisions) and [registry PR #3](https://github.com/andrew-bierman/rex-fleet/pull/3) | One Mac-to-Linux Tailscale trial selected one reachable host, captured output and confirmed cleanup. It used a preview.19/API 14 client and a preview.22/API 19 server. Real failing check rows, down-host latency, and broader endpoint prerequisites are still unverified. |
| [Test harness](../tests/README.md), [alias PR #4](https://github.com/andrew-bierman/rex-fleet/pull/4), [cleanup PR #5](https://github.com/andrew-bierman/rex-fleet/pull/5) and the `rxf-fog` factory report | Alias attribution and partial failures have fixture coverage. PR #5 recorded 36 executed e2e tests on preview.25/API 24 with isolated Unix sockets. That leaves real mixed-host discovery, timing and failure attribution to verify. |
| [Release v0.2.0](https://github.com/andrew-bierman/rex-fleet/releases/tag/v0.2.0), [tag manifest](https://github.com/andrew-bierman/rex-fleet/blob/v0.2.0/Cargo.toml), [version PR #11](https://github.com/andrew-bierman/rex-fleet/pull/11), [installer PR #10](https://github.com/andrew-bierman/rex-fleet/pull/10) and [CI](../.github/workflows/ci.yml) | The published `v0.2.0` tag resolves to `601de099`, where the crate version is `0.1.0`. PR #11 updated `main` afterward. CI checks formatting, Clippy, Cargo tests and installer selection with `NO_BUILD=1`. The private clone and cold build still need an authenticated release smoke. |
| Rex Fleet rig open-work snapshot and pre-filing recheck | `rxf-tdf` covers one-host discovery, `rxf-zli` covers fixture alias attribution, and `rxf-dk3` owns delayed create and orphan cleanup. `rxf-so8i` and `rxf-i0htj` track roadmap intent. They do not add separate blocker rows. |

## Ranked blockers

| Rank | Roadmap key | Rex Fleet bead | Depends on |
| --- | --- | --- | --- |
| 1 | [RXF-PILOT-INSTALL](#rxf-pilot-install) | `rxf-st4q2` | |
| 2 | [RXF-PILOT-ENDPOINTS](#rxf-pilot-endpoints) | `rxf-i6woa` | |
| 3 | [RXF-PILOT-REACHABILITY](#rxf-pilot-reachability) | `rxf-qmwis` | [RXF-PILOT-ENDPOINTS](#rxf-pilot-endpoints) |

### RXF-PILOT-INSTALL

Operators need to know exactly which binary they installed and which ref to
pin for rollback. From a fresh authenticated clone on each pilot controller
platform, build the candidate in a disposable `PREFIX`. Record the
installer-selected commit, the output of `"$PREFIX/bin/fleet" --version`, and
a one-host smoke using `"$PREFIX/bin/fleet" run`. The release tag, source commit
and reported version must agree. Reinstall a known-good ref into the same
disposable prefix for rollback, then repeat both the version check and the
one-host smoke with `"$PREFIX/bin/fleet"`.

### RXF-PILOT-ENDPOINTS

The initial trial covers one version pair. Verify authenticated access,
Bash, and server readiness for each endpoint admitted to the pilot. Record
the client/server versions and API revisions, explicit label selection,
a benign Bash command returning `fleet-ok` and exit 0, and cleanup of only
the trial session. Record observed compatibility warnings and any excluded
or skipped cases. The existing one-host discovery item supplies historical
registry evidence but covers a different revision and scope.

### RXF-PILOT-REACHABILITY

A down peer must not stall the controller, disappear from the results, or
produce an aggregate success. With a verified reachable endpoint and an
already-unavailable registered peer, record sanitized live check rows and
timing against the configured check limit. The approved smoke must show one
result per selected label, `fleet-ok` on the reachable host, a bounded and
correctly attributed failure for the unavailable peer, exit 2, and no
remaining trial sessions. A skipped live case leaves this gate open.

## Go-live exit criteria

- Read back executed evidence for all three blocker keys in the mapped beads.
  Each record identifies the tested build, the results, and the skipped cases.
  Use green CI, a merged PR and release readback where the work changes the
  project or its release. Keep sanitized real-host evidence on the owning beads.
- Confirm trial-session cleanup from before/after inventories and review the
  delayed-create risk with `rxf-dk3`. Before widening, require authorized
  remote recovery evidence or a demonstrated manual procedure that identifies
  and removes only the trial-owned session. Fixture coverage alone leaves the
  real recovery gap open.
- Record the maintainer-approved pilot roster, authenticated install and
  rollback ref, and the scope of the next run. Hold widening if a required
  remote case is skipped, a result is misattributed, the bound is exceeded, or
  a trial session cannot be accounted for.
