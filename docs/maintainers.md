# Maintaining lgp's releases and package repositories

For the people who cut releases. Users install as README "Installing" says.

## The release workflow

Pushing a tag `v<version>` (the version in `Cargo.toml`; `v0.2.0-rc.1` for a pre-release)
runs `.github/workflows/release.yml`:

1. **build**, **packages**: the static binaries, tarballs, `.deb` and `.rpm` for x86_64 and
   aarch64.
2. **sign**: build provenance for every file and a keyless Sigstore signature of
   `SHA256SUMS`, checked as README "Verifying a release" tells users to (ADR #59).
3. **release**: publishes the GitHub release.
4. **repo-key**, **pages**, **pages-deploy**: rebuild the signed apt and dnf repositories
   and deploy them to GitHub Pages. Without the repository key's secrets, repo-key ends
   with the warning *apt and dnf repositories not published* and the other two are
   skipped; the release is already published by then.

## The package repositories

The site, `https://ssan9876.github.io/lgp`, is built by `packaging/repo/build.sh`:

| Path | What |
|---|---|
| `deb/` | apt archive: `dists/{stable,testing}` with `InRelease`, `Release` and `Release.gpg`, `main/binary-{amd64,arm64}/Packages`; the `.deb` files in `pool/main/l/lgp/` |
| `rpm/stable/`, `rpm/testing/` | dnf repositories for x86_64 and aarch64: the `.rpm` files signed with `rpmsign`, `repodata/repomd.xml` signed in `repomd.xml.asc` |
| `lgp-archive-keyring.gpg`, `RPM-GPG-KEY-lgp` | the public key, binary for apt's `Signed-By` and armored for dnf's `gpgkey` |

**Channels.** `stable` has releases (tags without `-`); `testing` has releases and
pre-releases (`-alpha`, `-rc`, any tag with `-`, the rule the release job uses to mark a
pre-release). Each keeps its ten newest releases, so users can go back a few versions and
the site stays far below GitHub Pages' 1 GB (a release is about 13 MB). Before 1.0 every
tag is a pre-release: `stable` is empty and the pipeline is tried on `testing`.

**Rebuilt from the releases.** Every run starts from nothing: `packaging/repo/fetch-releases.sh`
lists the releases, takes each one whose `SHA256SUMS` is signed by this workflow for that
very tag (cosign, the exact identity) and whose packages match it, and the key signs only
those. Nothing is kept between runs: no `gh-pages` branch the workflow would need write
access to, and no download of the live site, whose content could not be trusted again. A
broken site is fixed by the next run; releases made before signing (0.1.0-alpha.8 and
older) are not in the repositories.

`packaging/repo/e2e-test.sh` tests all of this with throwaway keys in containers: Debian 12
and AlmaLinux 10 install from a local copy, configured as the README says, and refuse an
unsigned copy, a changed one, one signed by another key and a changed package. Run it after
changing anything in `packaging/repo/` or the README's setup lines:

```bash
cargo build --release --locked --target x86_64-unknown-linux-musl
packaging/repo/e2e-test.sh target/x86_64-unknown-linux-musl/release/lgp
```

## The repository key

Fingerprint: not created yet. *(Replace this line with the fingerprint, as
`gpg --fingerprint` prints it, when the key is made: README "Installing from the package
repositories" sends users here to check it.)*

Only the owner handles the private key. It lives in two places: the repository's Actions
secrets and an offline backup.

### Creating it

On a computer you trust, in a keyring of its own:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --quick-gen-key "lgp package repository <EMAIL>" rsa4096 sign 3y
gpg --fingerprint
gpg --armor --export-secret-keys <FINGERPRINT> > lgp-repo-private.asc
```

- `rsa4096`: every apt and rpm version reads it. `ed25519` also passes the end-to-end
  test on Debian 12 and AlmaLinux 10, but older rpm versions (RHEL 8's 4.14 among them)
  may not read EdDSA signatures.
- `sign`: a signing key with no subkeys, so the fingerprint users check is the one that
  signs.
- `3y`: it expires in three years; see Renewing. Give it a passphrase when gpg asks: the
  workflow needs both secrets.
- Keep `lgp-repo-private.asc`, the passphrase and the revocation certificate gpg wrote in
  `$GNUPGHOME/openpgp-revocs.d/<FINGERPRINT>.rev` offline (a password manager or an
  encrypted drive), then delete `$GNUPGHOME` and the `.asc` file.

### Enabling GitHub Pages

Do this before adding the secrets: once they are set, every release deploys.

1. Settings > Pages > Build and deployment > Source: **GitHub Actions**.
2. Settings > Environments > **github-pages** > Deployment branches and tags: add a rule
   for tags matching `v*`. Pages creates the environment allowing only the default branch,
   and the release workflow runs for a tag; without the rule pages-deploy is refused.

### Adding the secrets

Settings > Secrets and variables > Actions > New repository secret:

- `LGP_REPO_GPG_PRIVATE_KEY`: the whole content of `lgp-repo-private.asc`
- `LGP_REPO_GPG_PASSPHRASE`: its passphrase

Then put the fingerprint in this file (above) and take out of the README the sentence
saying the repositories appear with the first release after the key is set up, once they
have.

### Trying it before 1.0

Push the next pre-release tag: its run publishes the `testing` channel. To publish again
without a new tag (after adding the secrets, or after fixing the Pages settings), open the
latest Release run that has the pages jobs (Actions > Release) and re-run its
**repo-key** job, which re-runs the jobs after it too (GitHub allows a re-run for 30 days).
Then install on a test computer as the README says, with `Suites: testing` or
`rpm/testing`.

### Renewing

Before it expires (do it three months ahead), extend the key and update the secret:

```bash
gpg --quick-set-expire <FINGERPRINT> 3y
gpg --armor --export-secret-keys <FINGERPRINT> > lgp-repo-private.asc
```

The next release publishes the renewed public key. Users keep the copy they downloaded,
and apt refuses a signature from an expired key, so say in the release notes that they
must fetch it again: the README's `curl` line for apt, `sudo rpm --import
https://ssan9876.github.io/lgp/RPM-GPG-KEY-lgp` for dnf.

### Replacing it

If the key is lost or may have leaked: create a new one as above, replace both secrets and
publish a release, which signs everything with the new key. Every user must install the
new key; announce it with the new fingerprint. Publish the old key's revocation
certificate (`gpg --import <FINGERPRINT>.rev`, then `gpg --armor --export <FINGERPRINT>`)
in the announcement so that anyone checking the old key sees it revoked.
