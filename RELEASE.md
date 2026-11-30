# WSCALL Release Guide

This workspace publishes a crate family with dependency ordering:

1. `wscall-protocol`
2. `wscall-server`
3. `wscall-client`
4. `wscall`

Current target release: `0.7.1`

> **Transport TLS release**: `0.7.1` lets the server terminate TLS itself (`with_tls_pem` / `with_tls_config` / `is_tls`, rustls behind the opt-in `tls` feature) and teaches the Rust client to dial `wss://` behind a matching feature. The wire protocol stays at v3 and a default build still compiles no crypto backend in. The change is additive — no existing signature or default behavior moved; the only caveat shows up once a consumer enables `tls`, where a `ServerError` exhaustive match needs an arm for the new `TlsConfig` variant. It takes the patch slot rather than a minor bump because it breaks nothing and `wscall-protocol` has no source changes, which keeps that crate out of this publish (see below). Note the flip side: a caret dependency on `0.7` will pull this in on `cargo update`. See the `[0.7.1]` entry in `CHANGELOG.md` for full details.

## Pre-release checks

Run the standard quality gates from the workspace root:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
```

Because `tls` is opt-in, the feature-off paths need their own run — an all-features build never
compiles the plaintext stream variant or the `is_tls()` fallback:

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Confirm the feature really is isolating, i.e. a default build links no rustls:

```bash
cargo tree -p wscall-server -e normal | grep -c rustls   # expect 0
cargo tree -p wscall-server --features tls -e normal | grep rustls | sort -u
```

Validate the crate at the bottom of the chain that is actually being published (for `0.7.1`
that is `wscall-server`, since `wscall-protocol` is unchanged and stays at `0.7.0`):

```bash
cargo package -p wscall-server
```

Update release-facing documents before publishing:

1. Move relevant items from `Unreleased` to the target version in `CHANGELOG.md`.
2. Confirm `README.md` still reflects the current examples, lifecycle APIs, reconnect behavior, authentication, rate limiting, and feature flags.
3. Confirm the version number is aligned across the workspace, and that each internal dependency pin still resolves — a pin one level below the workspace version is intentional only when that crate has no source changes in this release.
4. Confirm `RELEASE.md` still reflects the current publish order and target version.

## Dependency publish caveat

For any release where the dependency version is not yet present on crates.io, `cargo package`
for `wscall-server`, `wscall-client`, and `wscall` can only be completed in publish order after
their lower-level crates become available on crates.io.

That means:

1. Publish `wscall-protocol` first.
2. Wait for crates.io index propagation.
3. Then run `cargo package -p wscall-server` and publish it.
4. Repeat for `wscall-client`.
5. Finally package and publish `wscall`.

**Exception for `0.7.1`**: `wscall-protocol` has no source changes in this release and every pin
on it stays at `0.7.0`, which the published registry can already satisfy — so steps 1–2 are
skipped and only three crates are published: `wscall-server`, `wscall-client`, `wscall`. A
release that does change the protocol crate must move those pins to the target version again and
returns to the full sequence above.

The facade is the exception to the exception: its `wscall-server` / `wscall-client` pins carry
`0.7.1`, because the facade's `tls` feature forwards into features that only exist there. Leaving
those pins at `0.7.0` resolves to the published crates and fails with
`wscall-client depends on feature tls but ... does not have that feature` — a manifest bug, not a
sequencing wait. Confirm the difference with `cargo package -p wscall --no-verify --allow-dirty`
before publishing: the expected failure at this point is `candidate versions found which didn't
match: 0.7.0, 0.6.0, ...`, which clears once server and client are live.

## Suggested command sequence

```bash
cargo package -p wscall-protocol
cargo publish -p wscall-protocol
# wait for crates.io index update

cargo package -p wscall-server
cargo publish -p wscall-server
# wait for crates.io index update

cargo package -p wscall-client
cargo publish -p wscall-client
# wait for crates.io index update

cargo package -p wscall
cargo publish -p wscall
```

For `0.7.1`, drop the first block and start at `wscall-server`.

## Release preflight checklist

Run through this list before the first `cargo publish`:

1. Working tree is clean or intentionally dirty for a local dry run.
2. Workspace version is set to `0.7.1`. The pins on `wscall-protocol` stay at `0.7.0` (unchanged crate, no republish), while the facade's pins on `wscall-server` and `wscall-client` carry `0.7.1` so the forwarded `tls` feature resolves.
3. `CHANGELOG.md` includes the target version notes.
4. `README.md` quick-start commands still work.
5. Workspace quality gates pass.
6. `wscall-protocol` packages successfully.
7. The crates.io names you intend to publish are still available.

## Post-release checklist

After publishing the full crate family:

1. Verify the docs.rs pages build for all four crates.
2. Tag the release in git if you use version tags.
3. Add a new empty `Unreleased` section to `CHANGELOG.md` if needed.
4. Re-run the quick-start example against the published dependency versions in a separate scratch project.

## Before the public release

Make sure each crate manifest has final values for:

1. `repository`
2. `homepage`
3. `documentation` if it changes from the docs.rs default
4. any additional `include` or `exclude` rules if you want tighter package contents

Current configured repository:

```text
https://github.com/Hinsir-zxc/wscall
```