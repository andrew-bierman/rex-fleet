# Rex Fleet agent notes

## Verify releases from the tagged source

When planning an install or release, compare the published tag's commit and
`Cargo.toml` version with `"$PREFIX/bin/fleet" --version` from a disposable
install. A version bump on `main` may be newer than the release. For example,
`v0.2.0` pointed to a commit that declared `0.1.0` even after PR #11 updated
`main`. Use a disposable authenticated cold install to close the release gate.
The installer CI case with `NO_BUILD=1` verifies tag selection, so keep that
evidence distinct from a build and a remote smoke. See the
[pilot roadmap](docs/ROADMAP.md).

Merging a `Cargo.toml` version bump to `main` publishes it. The
[release workflow](.github/workflows/release.yml) reruns CI on the merged
commit, then creates the `v<version>` tag and GitHub release. Other pushes
release nothing. A `v*` tag pushed by hand must match `Cargo.toml`.
