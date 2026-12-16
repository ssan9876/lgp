//! Signed releases (task harden-signing). The release workflow attests every
//! asset and signs SHA256SUMS keylessly; README "Verifying a release" tells a
//! user how to check both. These tests keep the two in step, and keep the
//! permission to mint an OIDC token on the one job that signs.
//!
//! AC1: every published file is attested, and a failed check (in the sign job,
//! or the publish job's own signature, hash and file-list check) stops the
//! release before anything is uploaded. AC2: SHA256SUMS is signed, and the
//! README's verification commands are the ones the workflow runs on itself
//! before publishing, and docs/COMPATIBILITY.md freezes the same identity and
//! file names. AC3: no other job (in any workflow) has id-token.
//! What these cannot show is that GitHub and Sigstore accept the run: the
//! sign job's own verify step does that on every release.

use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::Path;

const RELEASE: &str = include_str!("../../../.github/workflows/release.yml");
const README: &str = include_str!("../../../README.md");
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

    // Every workflow, every job: id-token belongs to release.yml's sign job alone.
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
    assert_eq!(holders, ["release.yml: sign"], "jobs with id-token permission");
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
    let readme = README.find("\n### Verifying a release\n").map(|at| &README[at..]).expect("README has \"### Verifying a release\"");
    let section = &readme[..readme[1..].find("\n## ").map_or(readme.len(), |e| e + 1)];
    for want in [
        format!("cosign verify-blob SHA256SUMS --bundle {BUNDLE} \\"),
        format!("--certificate-identity-regexp '{regexp}' \\"),
        format!("--certificate-oidc-issuer {issuer}"),
        "sha256sum --ignore-missing -c SHA256SUMS".to_owned(),
    ] {
        assert!(section.contains(&want), "README \"Verifying a release\" lacks {want:?}");
    }
    assert_eq!(issuer, "https://token.actions.githubusercontent.com");

    // The certificate GitHub's OIDC token gets for a tag run names the workflow file at the tag.
    // The regexp must accept that identity and only it: anchored, every dot escaped.
    let identity = format!("https://github.com/{}/{WORKFLOW_PATH}@refs/tags/v", repo());
    let literal = regexp.strip_prefix('^').expect("the regexp is anchored").replace("\\.", ".");
    assert_eq!(literal, identity, "the regexp is {regexp:?}");
    assert_eq!(regexp.matches('.').count(), regexp.matches("\\.").count(), "an unescaped . in {regexp:?}");
    assert!(section.contains(&format!("--certificate-identity {identity}")), "README's exact-identity example");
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
        README.contains(&format!("--repo {} \\\n  --signer-workflow {signer} \\\n  --source-ref refs/tags/v0.1.0-alpha.9\n", repo())),
        "README's gh attestation verify command"
    );
    // The minimum gh: --source-ref (2.68.0) and the exact --signer-workflow match (2.102.0, GHSA-wjmr-j3rp-mh2g).
    assert!(README.contains("Use gh 2.102.0 or later"), "README names no minimum gh version");
}
