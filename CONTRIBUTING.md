# Contributing

Bug reports, documentation fixes, tests and focused changes are welcome. Report
vulnerabilities privately, as described in the
[security policy](https://github.com/ThreatFlux/FluxEncrypt/security/policy),
not in a public issue.

## Toolchain

`rust-toolchain.toml` pins the development compiler, with clippy and rustfmt.
The minimum supported Rust version is `rust-version` in `Cargo.toml` (1.97.1);
CI also tests on beta and nightly. The build compiles AWS-LC, so it needs a C
compiler, and some targets also need CMake.

`make security`, `make features` and `make workflow-check` use cargo-audit,
cargo-deny, cargo-hack, actionlint and yamllint. The workflows in
`.github/workflows/` pin the cargo tool versions that CI runs. Set `ACTIONLINT`
or `YAMLLINT` when those tools are not on `PATH`.

## Checks

| Command | What it runs |
|---------|--------------|
| `make fmt-check clippy` | Formatting and Clippy with warnings denied |
| `make test` | All workspace tests in release mode |
| `make docs` | Rustdoc with warnings denied |
| `make examples-check` | Every example except `legacy_rsa` |
| `make features` | All feature combinations, and the core tests without default features |
| `make msrv` | A check of all targets on the minimum Rust version |
| `make security` | The RSA scope guard, cargo-audit and cargo-deny |
| `make workflow-check` | Action pins, script tests, actionlint and yamllint |
| `make bench-check` | Each benchmark once, in test mode |
| `make ci-local` | All of the above, plus a release build |

`make hooks-install` installs a pre-push hook that runs `make ci-local`. It
configures only the current Git worktree. Property tests run 8 cases with 10
shrink iterations; override `PROPTEST_CASES` and `PROPTEST_MAX_SHRINK_ITERS` to
search further with `cargo test`.

To check an image, build it and run the smoke test, which generates keys and
round-trips a file through the CLI entrypoint:

```bash
docker build --tag fluxencrypt:local .
./scripts/docker-smoke.sh fluxencrypt:local
```

An empty Trivy report on the scratch image does not show that the statically
linked code is free of vulnerabilities, because the image has no package
database. The build therefore checks which musl archive it linked and records it
in `/usr/share/doc/fluxencrypt/native-build.txt`, and cargo-audit and cargo-deny
cover the Rust dependencies.

## Compatibility rules

- Key and ciphertext formats are stable. The frozen fixtures under
  `fluxencrypt/tests/fixtures/` and `fluxencrypt-async/tests/fixtures/` must keep
  decrypting; never regenerate them to make a test pass.
- `hpke` and `ml-kem` are pinned to exact versions because the hybrid suites
  follow an IETF draft. Review an update as a wire format change, against
  [v2 encryption](docs/security/v2-encryption.md).
- Private RSA operations go through AWS-LC. `scripts/check-rsa-scope.py` rejects
  a return to the RustCrypto path; see
  [RSA private operations](docs/security/rsa-advisory.md).
- `compat/legacy-0-5` pins the published 0.5.0 crate on purpose. Leave that
  version alone when updating dependencies.

## Commits and pull requests

Branch from `main`, keep a pull request to one change, and include tests and
documentation. Commit subjects follow
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), because
the release workflow derives the next version from them.

## Releases

Releases are automated. Do not bump the version by hand in a pull request.

1. After CI and Security Audit pass on the current `main`, `auto-release.yml`
   opens or refreshes a version bump pull request from `automation/release`. It
   moves the `Unreleased` entries of `CHANGELOG.md` into a dated section and gets
   a comment with the CLI's version output before and after the bump. A changed
   dependency requirement in a published crate leads to at least a patch release.
2. An owner reviews and merges it. When CI and Security Audit pass on that exact
   merge commit, the workflow tags it, also if `main` has moved on by then.
3. The tag starts `release.yml`, which builds the CLI for six targets, attaches
   CycloneDX SBOMs, and publishes `fluxencrypt`, `fluxencrypt-async` and
   `fluxencrypt-cli` to crates.io through trusted publishing. Versions already on
   crates.io are skipped. The tag also starts `docker.yml`, which tests, scans,
   signs and tags the container image.

`release.yml` uses that `CHANGELOG.md` section as the release notes. It lists the
commits when nothing was under `Unreleased`, so add entries there for a change
that needs more than its commit subject.

To rehearse a release without tagging or publishing:

```bash
gh workflow run release.yml -f version=X.Y.Z -f dry_run=true
```

### Recovering an untagged version

A merged version bump stays untagged if CI or Security Audit fails on its merge
commit. The Auto Release run then names the version and fails. It only warns if
both checks also started for a newer commit on `main`. If the failure was
temporary, rerun the failed check. If a fix has to reach `main`, the workflow
refuses to tag the new commit with the old version bump. Open a replacement pull
request:

1. Review everything since the last tag and choose the version.
2. Create the branch `release/recover-vX.Y.Z` in this repository from the current
   `main`. Update the manifests and lockfiles if the version changes, and record
   the decision in `CHANGELOG.md`. The merge needs its own commit, so the branch
   cannot be empty.
3. State the version and scope in the pull request and merge it normally after
   owner approval. The workflow releases that exact merge commit once CI and
   Security Audit pass.
