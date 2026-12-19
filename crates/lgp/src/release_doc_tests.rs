//! Signed releases (task harden-signing). The release workflow attests every
//! asset and signs SHA256SUMS keylessly; docs/install.md "Verifying a release"
//! tells a user how to check both (the README's section until task
//! docs-split). These tests keep the two in step, and keep the
//! permission to mint an OIDC token on the one job that signs.
//!
//! AC1: every published file is attested, and a failed check (in the sign job,
//! or the publish job's own signature, hash and file-list check) stops the
//! release before anything is uploaded. AC2: SHA256SUMS is signed, and the
//! install guide's verification commands are the ones the workflow runs on itself
//! before publishing, and docs/COMPATIBILITY.md freezes the same identity and
//! file names. AC3: no other job (in any workflow) has id-token, except the
//! Pages deploy job.
//!
//! Task dist-repo AC2: the apt and dnf repositories' jobs keep the signing key
//! in one job that cannot write or deploy, give id-token only to a job that runs
//! nothing but actions/deploy-pages, and are skipped with a warning when the
//! key's secrets are missing. packaging/repo/e2e-test.sh tests the repositories.
//! What these cannot show is that GitHub and Sigstore accept the run: the
//! sign job's own verify step does that on every release.

use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::Path;

const RELEASE: &str = include_str!("../../../.github/workflows/release.yml");
const INSTALL: &str = include_str!("../../../docs/install.md");
const COMPAT: &str = include_str!("../../../docs/COMPATIBILITY.md");
const WORKFLOW_PATH: &str = ".github/workflows/release.yml";
const BUNDLE: &str = "SHA256SUMS.sigstore.json";

/// `owner/repo`, from `repository` in the workspace Cargo.toml.
fn repo() -> &'static str {
    env!("CARGO_PKG_REPOSITORY").strip_prefix("https://github.com/").expect("repository is a github.com URL")
}

fn release() -> Value {
    serde_yaml::from_str(RELEASE).expect("release.yml parses")
}

fn job<'a>(wf: &'a Value, name: &str) -> &'a Value {
    wf["jobs"].get(name).unwrap_or_else(|| panic!("release.yml has no job {name:?}"))
}

/// The step of `job` for which `pick` is true (exactly one).
fn step<'a>(job: &'a Value, what: &str, pick: impl Fn(&Value) -> bool) -> &'a Value {
    let found: Vec<&Value> = job["steps"].as_sequence().expect("steps").iter().filter(|s| pick(s)).collect();
    assert_eq!(found.len(), 1, "expected one step that {what}, found {}", found.len());
    found[0]
}

fn uses(prefix: &'static str) -> impl Fn(&Value) -> bool {
    move |s| s["uses"].as_str().is_some_and(|u| u.starts_with(prefix))
}

fn runs(text: &'static str) -> impl Fn(&Value) -> bool {
    move |s| s["run"].as_str().is_some_and(|r| r.contains(text))
}

/// The non-empty lines of a multi-line `with:` value.
fn lines(v: &Value) -> Vec<&str> {
    v.as_str().expect("a string").lines().map(str::trim).filter(|l| !l.is_empty()).collect()
}

/// A `permissions:` block as name -> level; `None` when absent.
fn permissions(v: &Value) -> Option<BTreeMap<String, String>> {
    match v.get("permissions")? {
        Value::Mapping(m) => Some(m.iter().map(|(k, v)| (k.as_str().unwrap().to_owned(), v.as_str().unwrap().to_owned())).collect()),
        other => panic!("permissions must list each permission, not {other:?} (write-all would include id-token)"),
    }
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn harden_signing_ac3_only_the_sign_job_can_mint_an_oidc_token() {
    let wf = release();
    assert_eq!(permissions(&wf), Some(map(&[("contents", "read")])), "release.yml's default permissions");
    assert_eq!(
        permissions(job(&wf, "sign")),
        Some(map(&[("contents", "read"), ("id-token", "write"), ("attestations", "write")])),
        "the sign job's permissions"
    );
    // The job that can write to the repository runs a third-party action: it must not also sign.
    assert_eq!(permissions(job(&wf, "release")), Some(map(&[("contents", "write")])), "the publish job's permissions");

    // Every workflow, every job: id-token belongs to release.yml's sign job, and to the Pages
    // deploy job, which only runs actions/deploy-pages (ADR #59; dist_repo_ac2_* below).
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut holders = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read .github/workflows") {
        let path = entry.unwrap().path();
        if !matches!(path.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
            continue;
        }
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let wf: Value = serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap_or_else(|e| panic!("{file}: {e}"));
        if permissions(&wf).is_some_and(|p| p.contains_key("id-token")) {
            holders.push(format!("{file} (workflow level)"));
        }
        for (name, job) in wf["jobs"].as_mapping().map(Mapping::iter).into_iter().flatten() {
            if permissions(job).is_some_and(|p| p.contains_key("id-token")) {
                holders.push(format!("{file}: {}", name.as_str().unwrap()));
            }
        }
    }
    assert_eq!(holders, ["release.yml: sign", "release.yml: pages-deploy"], "jobs with id-token permission");
}

/// A pinned action: `owner/name@<40 hex>`.
fn pinned(uses: &str) -> bool {
    uses.split_once('@').is_some_and(|(_, rev)| rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The text of a job, for searching.
fn text(job: &Value) -> String {
    serde_yaml::to_string(job).unwrap()
}

#[test]
fn dist_repo_ac2_the_pages_deploy_job_only_deploys() {
    // With id-token, a job of release.yml could get a Sigstore certificate for the release
    // workflow's identity: this one runs nothing but the pinned deploy action.
    let wf = release();
    let deploy = job(&wf, "pages-deploy");
    assert_eq!(permissions(deploy), Some(map(&[("pages", "write"), ("id-token", "write")])));
    let steps = deploy["steps"].as_sequence().unwrap();
    assert_eq!(steps.len(), 1, "pages-deploy has other steps: {steps:?}");
    let uses = steps[0]["uses"].as_str().unwrap_or_default();
    assert!(uses.starts_with("actions/deploy-pages@") && pinned(uses), "pages-deploy runs {uses:?}");
    assert!(steps[0].get("run").is_none() && steps[0].get("with").is_none());
    assert_eq!(deploy["needs"].as_str(), Some("pages"));
    assert_eq!(deploy["environment"]["name"].as_str(), Some("github-pages"));
    assert!(!text(deploy).contains("secrets."), "pages-deploy reads a secret");
}

#[test]
fn dist_repo_ac2_the_signing_key_stays_in_the_pages_job() {
    let wf = release();
    let (check, pages) = (job(&wf, "repo-key"), job(&wf, "pages"));
    assert_eq!(permissions(check), Some(map(&[])), "repo-key's permissions");
    assert_eq!(permissions(pages), Some(map(&[("contents", "read")])), "the pages job's permissions");
    // After the release is published, and only with the key.
    assert_eq!(check["needs"].as_str(), Some("release"));
    assert_eq!(pages["needs"].as_str(), Some("repo-key"));
    assert_eq!(pages["if"].as_str(), Some("needs.repo-key.outputs.present == 'true'"));

    // Only these two jobs read the key's secrets; the one that uses it runs pinned actions.
    for (name, j) in wf["jobs"].as_mapping().unwrap() {
        let name = name.as_str().unwrap();
        if !matches!(name, "repo-key" | "pages") {
            assert!(!text(j).contains("LGP_REPO_GPG"), "job {name} reads the repository key");
        }
    }
    for s in pages["steps"].as_sequence().unwrap() {
        if let Some(uses) = s["uses"].as_str() {
            assert!(pinned(uses), "the pages job runs {uses} unpinned");
        }
    }
    // The secrets live in an environment whose rule admits only v* tags (docs/maintainers.md):
    // environment secrets reach only that environment's jobs, so both jobs that read them are in it.
    for j in [check, pages] {
        assert_eq!(j["environment"].as_str(), Some("lgp-repo-signing"));
    }

    // The key is imported only after the untrusted release assets are checked, and removed,
    // even after a failure, before anything leaves the job.
    let fetch = position(pages, "fetches the releases", runs("packaging/repo/fetch-releases.sh"));
    let import = position(pages, "imports the key", runs("packaging/repo/import-key.sh"));
    let build = position(pages, "builds the site", runs("packaging/repo/build.sh"));
    let cleanup = position(pages, "removes the key", runs("gpgconf --kill all"));
    let upload = position(pages, "uploads the site", uses("actions/upload-pages-artifact@"));
    assert!(fetch < import && import < build && build < cleanup && cleanup < upload, "the pages job's order");
    let cleanup = &pages["steps"][cleanup];
    assert_eq!(cleanup["if"].as_str(), Some("always()"));
    assert!(cleanup["run"].as_str().unwrap().contains("rm -rf \"$RUNNER_TEMP/gnupg\" \"$RUNNER_TEMP/passphrase\""));

    // One build and one deploy at a time, none cancelled; separate groups, so that a
    // queued deploy cannot cancel the next release's pending build.
    for (name, group) in [("pages", "lgp-pages-build"), ("pages-deploy", "lgp-pages-deploy")] {
        let c = &job(&wf, name)["concurrency"];
        assert_eq!((c["group"].as_str(), c["cancel-in-progress"].as_bool()), (Some(group), Some(false)), "{name}");
    }
}

/// Runs repo-key's check with the two secrets set to `key` and `passphrase`: (stdout, GITHUB_OUTPUT).
fn check_repo_key(key: &str, passphrase: &str) -> (String, String) {
    let wf = release();
    let s = step(job(&wf, "repo-key"), "checks the secrets", |s| s["id"].as_str() == Some("check"));
    assert_eq!(s["env"]["KEY"].as_str(), Some("${{ secrets.LGP_REPO_GPG_PRIVATE_KEY }}"));
    assert_eq!(s["env"]["PASSPHRASE"].as_str(), Some("${{ secrets.LGP_REPO_GPG_PASSPHRASE }}"));
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("output");
    // GitHub's default shell for a run step.
    let run = std::process::Command::new("bash")
        .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", s["run"].as_str().unwrap()])
        .env("KEY", key)
        .env("PASSPHRASE", passphrase)
        .env("GITHUB_OUTPUT", &output)
        .output()
        .expect("run bash");
    assert!(run.status.success(), "the check failed: {run:?}");
    (String::from_utf8(run.stdout).unwrap(), std::fs::read_to_string(&output).unwrap())
}

#[test]
fn dist_repo_ac2_missing_secrets_skip_the_repositories_with_a_warning() {
    for (key, passphrase) in [("", ""), ("-----BEGIN PGP PRIVATE KEY BLOCK-----", ""), ("", "secret")] {
        let (stdout, output) = check_repo_key(key, passphrase);
        assert_eq!(output, "present=false\n");
        assert!(
            stdout.starts_with("::warning title=apt and dnf repositories not published::")
                && stdout.contains("LGP_REPO_GPG_PRIVATE_KEY and LGP_REPO_GPG_PASSPHRASE")
                && stdout.contains("docs/maintainers.md"),
            "the warning: {stdout}"
        );
    }
    let (stdout, output) = check_repo_key("-----BEGIN PGP PRIVATE KEY BLOCK-----", "secret");
    assert_eq!((stdout.as_str(), output.as_str()), ("", "present=true\n"));
}

#[test]
fn harden_signing_ac1_every_published_file_is_attested_and_checked() {
    let wf = release();
    let sign = job(&wf, "sign");
    let attest = step(sign, "uses actions/attest", uses("actions/attest@"));
    let attested = lines(&attest["with"]["subject-path"]);
    let publish = step(job(&wf, "release"), "publishes the release", uses("softprops/action-gh-release@"));
    let published = lines(&publish["with"]["files"]);

    let bundle = format!("dist/{BUNDLE}");
    let unattested: Vec<&str> = published.iter().copied().filter(|f| *f != bundle && !attested.contains(f)).collect();
    assert!(unattested.is_empty(), "published but not attested: {unattested:?}");
    assert!(published.contains(&bundle.as_str()), "the release does not publish {BUNDLE}");
    assert!(published.contains(&"dist/SHA256SUMS"), "the release does not publish SHA256SUMS");

    // SHA256SUMS and its bundle reach the publish job from the sign job, which it waits for,
    // and the publish job checks what it uploads against the signed list.
    let handed = step(sign, "uploads the checksums", uses("actions/upload-artifact@"));
    assert_eq!(lines(&handed["with"]["path"]), ["dist/SHA256SUMS", bundle.as_str()]);
    let needs: Vec<&str> = job(&wf, "release")["needs"].as_sequence().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(needs.contains(&"sign"), "the publish job does not wait for the sign job: {needs:?}");

    // The publish job checks the signature (this workflow, this tag), every hash, and that the
    // files its upload globs match are exactly the ones SHA256SUMS lists.
    let check = step(job(&wf, "release"), "checks SHA256SUMS", runs("sha256sum --strict -c SHA256SUMS"));
    assert_eq!(check["env"]["REPO"].as_str(), Some("${{ github.repository }}"));
    let run = check["run"].as_str().unwrap();
    for want in [
        format!("cosign verify-blob SHA256SUMS --bundle {BUNDLE} \\"),
        format!("--certificate-identity \"https://github.com/$REPO/{WORKFLOW_PATH}@$GITHUB_REF\" \\"),
        "--certificate-oidc-issuer https://token.actions.githubusercontent.com".to_owned(),
    ] {
        assert!(run.contains(&want), "the publish job's check lacks {want:?}: {run}");
    }
    let globs: Vec<&str> = published.iter().filter_map(|f| f.strip_prefix("dist/")).filter(|f| f.starts_with('*')).collect();
    assert_eq!(globs, ["*.tar.gz", "*.deb", "*.rpm"], "the upload's globs");
    assert!(
        run.contains(&format!("diff <(printf '%s\\n' {} | sort) <(sed 's/^[0-9a-f]\\{{64\\}}  //' SHA256SUMS | sort)", globs.join(" "))),
        "the publish job does not compare the uploaded files with SHA256SUMS: {run}"
    );
    step(job(&wf, "release"), "installs cosign", uses("sigstore/cosign-installer@"));
}

/// The index of the step for which `pick` is true.
fn position(job: &Value, what: &str, pick: impl Fn(&Value) -> bool) -> usize {
    job["steps"].as_sequence().unwrap().iter().position(pick).unwrap_or_else(|| panic!("no step that {what}"))
}

#[test]
fn harden_signing_ac1_a_failed_check_blocks_the_release() {
    let wf = release();
    let (sign, publish) = (job(&wf, "sign"), job(&wf, "release"));

    // Order: sign, verify, then hand over; check, then publish.
    let signs = position(sign, "signs", runs("cosign sign-blob"));
    let attests = position(sign, "attests", uses("actions/attest@"));
    let verifies = position(sign, "verifies", runs("cosign verify-blob"));
    let hands = position(sign, "uploads the checksums", uses("actions/upload-artifact@"));
    assert!(attests < verifies && signs < verifies && verifies < hands, "sign job order: attest {attests}, sign {signs}, verify {verifies}, upload {hands}");
    let checks = position(publish, "checks SHA256SUMS", runs("sha256sum --strict -c SHA256SUMS"));
    let uploads = position(publish, "publishes", uses("softprops/action-gh-release@"));
    assert!(checks < uploads, "the publish job uploads (step {uploads}) before it checks (step {checks})");

    // Nothing lets a failure through: no continue-on-error, and no if: (always(), failure(),
    // !cancelled() ...) on either job or any of their steps, so publish runs only after sign passed.
    for (name, job) in [("sign", sign), ("release", publish)] {
        for (at, s) in std::iter::once(job).chain(job["steps"].as_sequence().unwrap()).enumerate() {
            let what = if at == 0 { format!("job {name}") } else { format!("job {name}, step {}", at - 1) };
            assert!(s.get("continue-on-error").is_none(), "{what} has continue-on-error");
            assert!(s.get("if").is_none(), "{what} has an if: condition");
        }
    }

    // One run per tag at a time, and a run is never cancelled half-published.
    assert_eq!(wf["concurrency"]["group"].as_str(), Some("release-${{ github.ref }}"));
    assert_eq!(wf["concurrency"]["cancel-in-progress"].as_bool(), Some(false));
}

/// The sign job's verify step, with `$REPO` as a user's copy of the command would have it.
fn verify_step() -> String {
    let wf = release();
    let s = step(job(&wf, "sign"), "runs cosign verify-blob", runs("cosign verify-blob"));
    assert_eq!(s["env"]["REPO"].as_str(), Some("${{ github.repository }}"));
    s["run"].as_str().unwrap().replace("$REPO", repo())
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let at = text.find(start).unwrap_or_else(|| panic!("no {start:?} in {text}")) + start.len();
    &text[at..at + text[at..].find(end).unwrap()]
}

#[test]
fn harden_signing_ac2_sha256sums_is_signed_into_the_bundle_the_readme_names() {
    let wf = release();
    let sign = step(job(&wf, "sign"), "runs cosign sign-blob", runs("cosign sign-blob"));
    assert_eq!(sign["run"].as_str().unwrap().trim(), format!("cosign sign-blob --yes --bundle {BUNDLE} SHA256SUMS"));
    step(job(&wf, "sign"), "installs cosign", uses("sigstore/cosign-installer@"));
    assert!(verify_step().contains(&format!("cosign verify-blob SHA256SUMS --bundle {BUNDLE}")));
}

#[test]
fn harden_signing_ac2_readme_cosign_command_is_the_one_the_workflow_runs() {
    let run = verify_step();
    let regexp = between(&run, "--certificate-identity-regexp \"", "\"");
    let issuer = between(&run, "--certificate-oidc-issuer ", "\n");
    let doc = INSTALL.find("\n### Verifying a release\n").map(|at| &INSTALL[at..]).expect("docs/install.md has \"### Verifying a release\"");
    let section = &doc[..doc[1..].find("\n## ").map_or(doc.len(), |e| e + 1)];
    for want in [
        format!("cosign verify-blob SHA256SUMS --bundle {BUNDLE} \\"),
        format!("--certificate-identity-regexp '{regexp}' \\"),
        format!("--certificate-oidc-issuer {issuer}"),
        "sha256sum --ignore-missing -c SHA256SUMS".to_owned(),
    ] {
        assert!(section.contains(&want), "docs/install.md \"Verifying a release\" lacks {want:?}");
    }
    assert_eq!(issuer, "https://token.actions.githubusercontent.com");

    // The certificate GitHub's OIDC token gets for a tag run names the workflow file at the tag.
    // The regexp must accept that identity and only it: anchored, every dot escaped.
    let identity = format!("https://github.com/{}/{WORKFLOW_PATH}@refs/tags/v", repo());
    let literal = regexp.strip_prefix('^').expect("the regexp is anchored").replace("\\.", ".");
    assert_eq!(literal, identity, "the regexp is {regexp:?}");
    assert_eq!(regexp.matches('.').count(), regexp.matches("\\.").count(), "an unescaped . in {regexp:?}");
    assert!(section.contains(&format!("--certificate-identity {identity}")), "docs/install.md's exact-identity example");
    assert!(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(WORKFLOW_PATH).is_file());

    // docs/COMPATIBILITY.md section 8 freezes the same identity, issuer and bundle name.
    let row = COMPAT.lines().find(|l| l.starts_with("| Release signatures |")).expect("COMPATIBILITY.md has a Release signatures row");
    for want in [format!("`{identity}<version>`"), format!("issuer `{issuer}`")] {
        assert!(row.contains(&want), "COMPATIBILITY.md's Release signatures row lacks {want:?}");
    }
    let assets = COMPAT.lines().find(|l| l.starts_with("| Release assets |")).expect("COMPATIBILITY.md has a Release assets row");
    assert!(assets.contains(&format!("`{BUNDLE}`")), "COMPATIBILITY.md's Release assets row lacks {BUNDLE}");
}

#[test]
fn harden_signing_ac1_readme_gh_command_is_the_one_the_workflow_runs() {
    let run = verify_step();
    let signer = format!("{}/{WORKFLOW_PATH}", repo());
    // --signer-workflow alone accepts a run for any ref: both pin the tag.
    assert!(
        run.contains(&format!("gh attestation verify \"$f\" --repo \"{}\" --signer-workflow \"{signer}\" \\\n    --source-ref \"$GITHUB_REF\"\n", repo())),
        "the sign job's gh attestation verify: {run}"
    );
    assert!(run.contains("for f in *.tar.gz *.deb *.rpm SHA256SUMS; do"), "the sign job verifies every attested file");
    assert!(
        INSTALL.contains(&format!("--repo {} \\\n  --signer-workflow {signer} \\\n  --source-ref refs/tags/v0.1.0-alpha.9\n", repo())),
        "docs/install.md's gh attestation verify command"
    );
    // The minimum gh: --source-ref (2.68.0) and the exact --signer-workflow match (2.102.0, GHSA-wjmr-j3rp-mh2g).
    assert!(INSTALL.contains("Use gh 2.102.0 or later"), "docs/install.md names no minimum gh version");
}
