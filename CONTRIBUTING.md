# Contributing to lgp

Thanks for helping. Bug reports, policy requests and pull requests are all welcome.

## Building and testing

lgp targets Linux. Build and test on a Linux machine or in WSL (on Windows, run cargo
inside WSL, not on the Windows side). You need Rust 1.85 or newer (`rustup` is easiest).

```bash
cargo build                                       # target/debug/lgp
cargo test                                        # unit tests, no domain needed
cargo fmt --all                                   # format
cargo clippy --all-targets -- -D warnings         # lint
```

Every pull request must pass the same checks CI runs: `cargo fmt --all --check`,
`cargo clippy --all-targets --locked -- -D warnings`, and `cargo test --locked` on stable
and on the minimum supported Rust version (`rust-version` in `Cargo.toml`), and
`python3 scripts/check-links.py README.md docs CONTRIBUTING.md SECURITY.md`, which checks
every relative link and anchor of the documentation.

The README is the overview; the user guides are in `docs/`:
[install.md](docs/install.md), [admin-guide.md](docs/admin-guide.md),
[troubleshooting.md](docs/troubleshooting.md), [upgrading.md](docs/upgrading.md) and
[support.md](docs/support.md). Document a new setting in the guide of its area.

New behavior needs tests. Most logic lives in `crates/lgp-core` (no I/O) and in the
client-side extensions under `crates/lgp/src/cse`, which have a test harness that needs
no domain. If a change can only be checked against a real domain controller, say so in
the pull request and describe what you tried; [docs/LAB.md](docs/LAB.md) explains how to
build a test domain.

## Adding a policy

Follow [docs/ARCHITECTURE.md, "Adding a policy"](docs/ARCHITECTURE.md#adding-a-policy):
define it in `policies/linux.yaml`, read it in a client-side extension, add a test that
enables it, checks the result, clears it and checks that everything was reverted, then
regenerate the ADMX files (`lgp admx --out admx`) and the policy reference
(`LGP_BLESS=1 cargo test -p lgp-core policy_doc`, which rewrites
[docs/policies.md](docs/policies.md)) and commit them.

Policy ids, registry keys and element ids are a stable contract: GPOs store values under
them, so never rename one that has been released.

## Pull requests

* Keep a pull request to one change, and describe what it does and how you tested it.
* Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for anything a
  user would notice.
* Security problems go through [SECURITY.md](SECURITY.md), not a public issue or PR.

No Developer Certificate of Origin (DCO) sign-off or CLA is required.

## License

lgp is licensed under either of the Apache License, Version 2.0
([LICENSE-APACHE](LICENSE-APACHE)) or the MIT license ([LICENSE-MIT](LICENSE-MIT)), at
your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
