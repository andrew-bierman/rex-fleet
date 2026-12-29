# Rex Fleet agent notes

## Verify releases from the tagged source

When planning an install or release, compare the published tag's commit and
`Cargo.toml` version with `"$PREFIX/bin/fleet" --version` from a disposable
install. `main` always declares `0.0.0`; only a tag holds a real number. For example,
`v0.2.0` pointed to a commit that declared `0.1.0` even after PR #11 updated
`main`. Use a disposable authenticated cold install to close the release gate.
The installer CI case with `NO_BUILD=1` verifies tag selection, so keep that
evidence distinct from a build and a remote smoke. See the
[pilot roadmap](docs/ROADMAP.md).

## Releases are automatic

Never edit a version number. When a merge to `main` contains a fix or a feature
and CI passes on that commit, [version.yml](.github/workflows/version.yml) tags
the next version and starts the [release workflow](.github/workflows/release.yml),
which reruns CI on the tag and creates the GitHub release. `install.sh` picks up
the new tag, so merge only what is ready to ship.

- A feature or a breaking change raises the minor number, and any other change
  that ships raises the patch. Merges with only docs, tests or CI commits release
  nothing. The commit subjects decide: see the
  [table](https://github.com/andrew-bierman/.github#versionyml).
- `Cargo.toml` and `Cargo.lock` read `0.0.0` on branches, and the real number in
  the tag.
- To choose the next number yourself, raise `start` in
  [version.json](.github/version.json) in a PR.
- Below 1.0, an Amber range such as `^0.3.0` picks up fixes in 0.3.x but not
  0.4.0. After a minor release, raise the range in the README.
