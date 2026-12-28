# Spec 197: the release mechanics, checked before the first tag

- **Status**: implemented
- **Date**: 2026-12-07
- **Author**: hugr-lab

## Summary

The first release is a tag on main: the distribution workflow builds every platform, the release job
publishes the files with checksums and provenance, and community-extensions builds the same commit for
`INSTALL acl FROM community`. The release job had never run. Read against today's matrix it would have
failed the first tag, so this fixes it, adds a way to rehearse it without a tag, and replaces the docs'
"pre-release" notes with how to install.

## Problem

- **The release job counted nine platforms.** The matrix had nine before wasm and osx_amd64 were
  excluded (2026-09-14). The distribution builds five now (`linux_amd64`, `linux_arm64`, `osx_arm64`,
  `windows_amd64`, `windows_amd64_mingw` - main's run 47362872777), so `[ "$found" -ge 9 ]` failed every
  tag before a file was published.
- **Nothing exercised the job without a tag**, and a tag is the release itself (an rc tag publishes a
  pre-release page). The job's own logic - which artifact is which platform, the file names, the
  checksums - is the part most likely to be wrong and the cheapest to check.
- **The docs said "pre-release"** (README, the site's index and getting-started) and told a reader to
  build from source against the 2.0 release branch. Since spec 185 the pin is duckdb's `v2.0.1` tag, which
  is what community-extensions builds for.

## Design

- **The platforms are named, not counted.** The collect step lists the five platforms. An artifact of a
  platform not on the list fails the job, and so does a listed platform with no artifact. A platform
  added to the matrix is added here and to description.yml's exclusions on purpose.
- **A rehearsal by dispatch.** `workflow_dispatch` takes `rehearse_release` (boolean). With it the release
  job runs after the build on any ref: it collects and checksums exactly as a tag would, under the
  version `0.0.0-rehearsal.<run>`, and uploads the result as the artifact `release-rehearsal` (7 days).
  Attestation and the GitHub release run only on a PUSHED `v*` tag; a dispatch on a tag rehearses too.
  Only artifacts named `acl-*-extension-*` are read, so another artifact of the run is no platform. What
  a rehearsal cannot check is the two publishing steps; the rc tag (the owner's) checks them.
- **A file is named `acl.<version>.<platform>.duckdb_extension`.** The rehearsal found that the old name did not
  load: duckdb takes an extension's name from its file name up to the first dot and calls
  `<name>_duckdb_cpp_init`, so `acl-0.0.0-rehearsal.453-osx_arm64.duckdb_extension` looked for
  `acl-0_duckdb_cpp_init`. With the new name `LOAD` and `INSTALL '<file>'` (which stores it as
  `acl.duckdb_extension`) work on a stock duckdb v2.0.1 started with `-unsigned` - checked on the rehearsal's
  osx_arm64 file, a principal's read included.
- **The release page says how to install.** The signed way is our extension repository
  (extensions.hugr-lab.com): `INSTALL acl FROM hugr VERSION '<tag>'`, which works for a release candidate too -
  community-extensions has accepted releases only. A file from the page is unsigned: a duckdb of the version it
  names, started with `-unsigned`.
- **Docs.** README and the site's index show the install. Getting started's first step is *Install and
  load*: community, the GitHub release's files with the checksum and attestation check, or a build from
  source. The version is not written into the docs; the release names it.

### community-extensions builds what we build

Checked against their `build.yml` and `scripts/build.py` (2026-12-07). They call the same reusable
workflow (`extension-ci-tools/_extension_distribution.yml@v2.0-cyanoptera`) at duckdb `8d78114` (the
`v2.0.1` tag, our pin) with the same default vcpkg commit (`cd61e1e`, as `ci_tools_version`
`v2.0-cyanoptera` sets), `exclude_archs` from `excluded_platforms`, `extra_toolchains` from
`requires_toolchains`. For the latest stable duckdb they build `repo.ref`. Our distribution passes the same
inputs, so a green distribution on the tagged commit is the community build, run first. The differences:
their `reduced_ci_mode: auto` (fewer platforms on a pull request) and `duckdb_commit` instead of
`duckdb_version` (the same commit).

### The steps, in order

1. Merge this. Dispatch `distribution.yml` with `rehearse_release` on main and read the artifact.
2. The owner tags. `v0.1.0-rc1` checks the attestation and the page (a pre-release); `v0.1.0` is the
   release.
3. `packaging/community-extensions/description.yml`: `ref` = the tag's commit SHA, `version` = the
   tag's version. The owner submits it to duckdb/community-extensions.
4. acl-otel re-pins `ACL_BASE` to the tag and follows the same steps.

## Enforcement & security

No code path changes. The attestation stays on every published file. A rehearsal publishes nothing: its
files are a workflow artifact of the run, and its version string cannot be mistaken for a release.

## Testing

- The collect step's script, run on fake artifact directories: the five platforms pass and are named
  `acl.<version>.<platform>.duckdb_extension[.ext]`; a missing platform and an unnamed one each fail
  with the error naming it.
- A dispatched rehearsal on this branch (run 47807044168): five files and `SHA256SUMS.txt`, both publishing
  steps skipped. Its files verify against the sums, and the osx_arm64 one, renamed as above, loads in a stock
  duckdb v2.0.1 and serves a principal's read (`ACL ROLE "r" SELECT * FROM v` = 42).

## Alternatives considered

- **An rc tag as the only rehearsal.** It is the release process itself: every miss is a public page to
  clean up, and it needs the owner each time.
- **Counting `>= 5`.** A count passes a run that lost one platform and gained another.

## Follow-ups

- Signing our own files (beyond community's) waits for the extension repository's key (hugr-platform
  design §7.3).
