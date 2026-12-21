//! Tests of the trusted-roots CSE. `sha1sum` and `openssl` are the real tools
//! (they only read stdin), so the checks of [`accept`] run on real output; every
//! other command goes to the fake runner.

use super::*;
use crate::cse::gpp::ItemOutcome;
use crate::cse::testing::Harness;
use crate::cse::CseStatus;
use crate::rsop::{self, Rsop};
use crate::source::Directory;
use crate::sssd_config::SSSD_CONF;
use crate::sys::testing::{install, FakeRunner};
use crate::sys::{CmdOut, RealRunner, Runner};
use lgp_core::certblob::ROOT_CERTIFICATES_KEY;
use lgp_core::registry::Source;
use lgp_core::regpol::{self, PolEntry};

const ROOT: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/root-ca.der");
const ENTERPRISE: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/enterprise-ca.der");
const LEAF: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/leaf.der");
const EXPIRED: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/expired-ca.der");
const NO_EXTENSIONS: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/no-extensions.der");
const FUTURE: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/future-ca.der");
const ROOT_EKU_BLOB: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/root-ca-eku.blob");
const ROOT_DISALLOWED_BLOB: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/root-ca-disallowed.blob");
const ROOT_POL: &[u8] = include_bytes!("../../../../lgp-core/tests/fixtures/certs/Registry.pol");

const ROOT_SHA1: &str = "d2e812a002271d93eacdc530272f3d46bac11c96";
const ENTERPRISE_SHA1: &str = "df7a5e2287ad2bee0cfec3b2cfc6b0380a9a69c5";
const LEAF_SHA1: &str = "92e567adeafd3965f8412075141c964cea1dc0fb";
const EXPIRED_SHA1: &str = "4298442caab82428e16f8dd7c777cb971d82927e";
const FUTURE_SHA1: &str = "75470f33297010b13e020d31f970d738eb61e0a2";
const NO_EXTENSIONS_SHA1: &str = "05679515472f51acf00e7fa794806a67cbbf670e";
/// SHA-1 of `not a certificate`.
const GARBAGE_SHA1: &str = "34491fe877745149646ce28c6b98961e9124390b";

const JOIN_SSSD_CONF: &str =
    "# Written by `lgp join`.\n[sssd]\ndomains = corp.example.com\nservices = nss, pam\n\n[domain/corp.example.com]\nid_provider = ad\n";

/// The real `sha1sum` and `openssl`, the fake runner for everything else.
struct RealTools(FakeRunner);

impl Runner for RealTools {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        if cmd.program == "sha1sum" || cmd.program == "openssl" {
            self.0.log.lock().unwrap().push(cmd.display());
            return RealRunner.run(cmd);
        }
        self.0.run(cmd)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fam {
    Debian,
    RedHat,
    /// openSUSE Leap 16 and Tumbleweed (the lab, docs/LAB.md "Distribution matrix").
    Suse,
    Arch,
}

const FAMILIES: [Fam; 4] = [Fam::Debian, Fam::RedHat, Fam::Suse, Fam::Arch];

fn harness(f: Fam) -> Harness {
    let mut h = Harness::new();
    match f {
        Fam::Debian => {}
        Fam::RedHat => h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\""),
        Fam::Suse => h.distro = Distro::from_os_release("ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"16.0\""),
        Fam::Arch => h.distro = Distro::from_os_release("ID=arch"),
    }
    h.sys = Sys::new(h.dir.path().to_path_buf(), false, Box::new(RealTools(h.fake.clone())));
    h
}

/// The anchors directory; on every family but Debian it is the distribution's and
/// exists before lgp runs (lgp's files have an `lgp-` prefix there).
fn anchor_dir(f: Fam) -> &'static str {
    match f {
        Fam::Debian => DEBIAN_DIR,
        Fam::RedHat => REDHAT_DIR,
        Fam::Suse => SUSE_DIR,
        Fam::Arch => ARCH_DIR,
    }
}

fn anchor(f: Fam, sha1: &str) -> String {
    match f {
        Fam::Debian => format!("{DEBIAN_DIR}/{sha1}.crt"),
        _ => format!("{}/lgp-{sha1}.pem", anchor_dir(f)),
    }
}

fn update_tool(f: Fam) -> &'static str {
    match f {
        Fam::Debian | Fam::Suse => "update-ca-certificates",
        Fam::RedHat | Fam::Arch => "update-ca-trust extract",
    }
}

fn updates(h: &Harness, f: Fam) -> usize {
    h.fake.commands().iter().filter(|c| c.as_str() == update_tool(f)).count()
}

/// A serialized certificate blob with just the certificate (property 32).
fn blob(der: &[u8]) -> Vec<u8> {
    let mut b = 32u32.to_le_bytes().to_vec();
    b.extend(1u32.to_le_bytes());
    b.extend((der.len() as u32).to_le_bytes());
    b.extend(der);
    b
}

fn gpo_root(h: &mut Harness, gpo: &str, thumb: &str, blob: Vec<u8>) {
    let key = format!("{ROOT_CERTIFICATES_KEY}\\{}", thumb.to_ascii_uppercase());
    h.reg.apply(&[PolEntry::new(key, "Blob", &RegValue::Binary(blob))], &Source::new(format!("{{{gpo}}}"), gpo));
}

/// SHA-1 fingerprint of a PEM file, as the real openssl reads it.
fn pem_sha1(h: &Harness, path: &str) -> String {
    let out = std::process::Command::new("openssl").args(["x509", "-noout", "-fingerprint", "-sha1", "-in"]).arg(h.sys.path(path)).output().unwrap();
    assert!(out.status.success(), "{path}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().rsplit('=').next().unwrap().replace(':', "").to_ascii_lowercase()
}

/// An AD whose Public Key Services hold `roots` and `ntauth`; `None` = unreachable.
#[derive(Default)]
struct Ad {
    roots: Option<Vec<&'static [u8]>>,
    ntauth: Option<Vec<&'static [u8]>>,
}

impl Directory for Ad {
    fn group_dn(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn sid_name(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    fn pki_certificates(&self, store: PkiStore) -> Result<Vec<Vec<u8>>> {
        let certs = match store {
            PkiStore::RootCas => &self.roots,
            PkiStore::NtAuth => &self.ntauth,
        };
        certs.as_ref().map(|c| c.iter().map(|d| d.to_vec()).collect()).ok_or_else(|| anyhow::anyhow!("Can't contact LDAP server"))
    }
}

fn no_ad_roots() -> Ad {
    Ad { roots: Some(Vec::new()), ntauth: Some(Vec::new()) }
}

#[test]
fn accept_takes_a_ca_and_refuses_the_rest() {
    let h = harness(Fam::Debian);
    let a = accept(&h.sys, ROOT, Some(&ROOT_SHA1.to_ascii_uppercase()), &[]).unwrap();
    assert_eq!(a.thumbprint(), ROOT_SHA1);
    assert_eq!(a.subject(), "CN=lgp test root CA,O=example");
    assert!(a.pem().starts_with("-----BEGIN CERTIFICATE-----\n") && a.pem().ends_with("\n-----END CERTIFICATE-----\n"));
    assert!(a.pem().lines().all(|l| l.len() <= 64));
    assert_eq!(accept(&h.sys, ENTERPRISE, None, &[]).unwrap().thumbprint(), ENTERPRISE_SHA1);
    // Bytes after the certificate would go into the trust store unchecked.
    let trailing = [ROOT, b"\x00"].concat();
    let two = [ROOT, ENTERPRISE].concat();
    // The root with a non-minimal length (three length bytes, a leading zero).
    assert_eq!(&ROOT[..4], b"\x30\x82\x03\x2c", "the fixture's own length field");
    let padded = [&b"\x30\x83\x00\x03\x2c"[..], &ROOT[4..]].concat();
    for (der, why) in [
        (&trailing[..], "not exactly one DER SEQUENCE"),
        (&two[..], "not exactly one DER SEQUENCE"),
        (&b"\x30\x80\x00\x00"[..], "not exactly one DER SEQUENCE"),
        (&b"\x30\x89\xff\xff\xff\xff\xff\xff\xff\xff\xff"[..], "not exactly one DER SEQUENCE"),
        (&padded[..], "not exactly one DER SEQUENCE"),
        (&b"\x30\x81\x03\x02\x01\x01"[..], "not exactly one DER SEQUENCE"),
        (&b"\x30\x84\x00\x00\x00\x03\x02\x01\x01"[..], "not exactly one DER SEQUENCE"),
        (FUTURE, "not valid yet (from 2099-01-01 00:00 UTC)"),
        (LEAF, "not a CA"),
        (NO_EXTENSIONS, "not a CA"),
        (EXPIRED, ") has expired"),
        (&b"not a certificate"[..], "does not parse"),
        (&ROOT[..ROOT.len() - 1], "does not parse"),
        (&[][..], "empty"),
    ] {
        let e = format!("{:#}", accept(&h.sys, der, None, &[]).unwrap_err());
        assert!(e.contains(why), "{e}");
    }
    // A well-formed SEQUENCE that is not a certificate: the real openssl refuses it.
    let e = format!("{:#}", accept(&h.sys, b"\x30\x03\x02\x01\x01", None, &[]).unwrap_err());
    assert!(e.contains("does not parse as a DER certificate") && !e.contains("not exactly one"), "{e}");
    // A blob property that restricts the root's purposes, or an unknown one.
    for (props, why) in [(&[3, 9, 32][..], "property 9"), (&[122, 32][..], "property 122"), (&[32, 83][..], "property 83")] {
        let e = format!("{:#}", accept(&h.sys, ROOT, Some(ROOT_SHA1), props).unwrap_err());
        assert!(e.contains(why), "{e}");
    }
    assert!(accept(&h.sys, ROOT, Some(ROOT_SHA1), &[3, 4, 20, 15, 32]).is_ok());
}

#[test]
fn accept_refuses_when_a_tool_is_missing_or_fails() {
    // Plain fake runner: sha1sum prints nothing, then openssl fails.
    let (_d, sys, fake) = crate::sys::testing::sys();
    assert!(accept(&sys, ROOT, None, &[]).is_err());
    fake.respond("sha1sum", 0, &format!("{ROOT_SHA1}  -\n"));
    fake.respond("openssl", 127, "");
    assert!(format!("{:#}", accept(&sys, ROOT, None, &[]).unwrap_err()).contains("does not parse"));
    // A subject line alone is not CA:TRUE.
    fake.respond("openssl x509 -inform DER -noout -subject", 0, "subject=CN=CA:TRUE\n");
    assert!(format!("{:#}", accept(&sys, ROOT, None, &[]).unwrap_err()).contains("not a CA"));
}

/// AC2: a GPO root CA (from the GPMC-style Registry.pol) is written to the distro's
/// anchor path and the update tool runs; no change, no run; unlinking removes it
/// and runs the tool again.
#[test]
fn ac2_gpo_root_is_anchored_and_unlinking_removes_it() {
    for f in FAMILIES {
        let mut h = harness(f);
        h.reg.apply(&regpol::parse(ROOT_POL).unwrap(), &Source::new("{PKI}", "PKI Roots"));
        let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_eq!(r.status, CseStatus::Ok, "{f:?}: {:?}", r.detail);
        assert!(r.warnings.is_empty(), "{f:?}: {:?}", r.warnings);
        let path = anchor(f, ROOT_SHA1);
        assert!(h.file(&path).unwrap().starts_with("-----BEGIN CERTIFICATE-----\n"), "{f:?}");
        assert_eq!(pem_sha1(&h, &path), ROOT_SHA1, "{f:?}: the anchor is the GPO's certificate");
        assert_eq!(std::fs::metadata(h.sys.path(&path)).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777).unwrap(), 0o644);
        assert_eq!(updates(&h, f), 1, "{f:?}");

        // No change: no update run.
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_eq!(updates(&h, f), 1, "{f:?}");

        // Unlinked.
        h.clear();
        let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(h.file(&path).is_none(), "{f:?}");
        assert_eq!(updates(&h, f), 2, "{f:?}");
        if f == Fam::Debian {
            assert!(!h.sys.exists(DEBIAN_DIR), "the directory lgp made goes with its last file");
        }
    }
}

/// AC2: an update tool that fails runs again at the next refresh, though the files
/// no longer change.
#[test]
fn ac2_a_failed_update_is_retried() {
    for f in FAMILIES {
        let mut h = harness(f);
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.fake.respond(update_tool(f), 1, "cannot write the bundle");
        let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_eq!(r.status, CseStatus::Error, "{f:?}");
        // lgp result still lists the root on disk, marked with the failure.
        assert_eq!(r.items.len(), 1, "{f:?}: {:?}", r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed);
        assert_eq!(r.items[0].name, "CN=lgp test root CA,O=example");
        assert!(
            r.items[0].detail.as_deref().unwrap().contains("not settled") && r.items[0].detail.as_deref().unwrap().contains("cannot write the bundle"),
            "{:?}",
            r.items
        );
        h.fake.respond(update_tool(f), 0, "");
        assert_eq!(h.run_with(&TrustedRoots, Some(&no_ad_roots()), None).status, CseStatus::Ok);
        assert_eq!(updates(&h, f), 2, "{f:?}");
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_eq!(updates(&h, f), 2, "{f:?}");
    }
}

/// AC3: a thumbprint mismatch, a non-CA, an expired or unparsable certificate and
/// a malformed blob are skipped with a warning naming the GPO and the thumbprint.
#[test]
fn ac3_bad_certificates_are_skipped_with_a_warning_naming_gpo_and_thumbprint() {
    for f in FAMILIES {
        let mut h = harness(f);
        let mismatch = "1111111111111111111111111111111111111111";
        let malformed = "2222222222222222222222222222222222222222";
        gpo_root(&mut h, "Bad Roots", mismatch, blob(ROOT));
        gpo_root(&mut h, "Bad Roots", LEAF_SHA1, blob(LEAF));
        gpo_root(&mut h, "Bad Roots", EXPIRED_SHA1, blob(EXPIRED));
        gpo_root(&mut h, "Bad Roots", NO_EXTENSIONS_SHA1, blob(NO_EXTENSIONS));
        gpo_root(&mut h, "Bad Roots", GARBAGE_SHA1, blob(b"not a certificate"));
        gpo_root(&mut h, "Bad Roots", malformed, blob(ROOT)[..100].to_vec());
        let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![LEAF]), ntauth: None }), None);
        assert_eq!(r.status, CseStatus::Ok, "{f:?}: {:?}", r.detail);
        for (thumb, why) in [
            (mismatch, "not the thumbprint"),
            (LEAF_SHA1, "not a CA"),
            (EXPIRED_SHA1, ") has expired"),
            (NO_EXTENSIONS_SHA1, "not a CA"),
            (GARBAGE_SHA1, "does not parse"),
            (malformed, "truncated"),
        ] {
            assert!(
                r.warnings.iter().any(|w| w.contains("GPO \"Bad Roots\"") && w.contains(thumb) && w.contains(why)),
                "{f:?}: no warning for {thumb} ({why}): {:?}",
                r.warnings
            );
        }
        assert!(r.warnings.iter().any(|w| w.contains(AD_SOURCE) && w.contains(LEAF_SHA1) && w.contains("not a CA")), "{:?}", r.warnings);
        assert_eq!(r.warnings.len(), 7, "{:?}", r.warnings);
        assert!(r.items.is_empty());
        assert_eq!(updates(&h, f), 0, "nothing trusted, nothing to update");
        assert!(!h.sys.exists(anchor_dir(f)), "{f:?}: no file written");
    }
}

/// AC4: the AD enterprise roots are trusted by default; offline (or when AD cannot
/// be read) the last set stays; `EnterpriseRoots` Disabled removes them.
#[test]
fn ac4_enterprise_roots_default_on_kept_offline_removed_when_disabled() {
    for f in FAMILIES {
        let mut h = harness(f);
        let path = anchor(f, ENTERPRISE_SHA1);
        let ad = Ad { roots: Some(vec![ENTERPRISE]), ntauth: None };
        let r = h.run_with(&TrustedRoots, Some(&ad), None);
        assert_eq!(r.status, CseStatus::Ok, "{f:?}: {:?}", r.detail);
        assert_eq!(pem_sha1(&h, &path), ENTERPRISE_SHA1, "{f:?}");
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].gpo, "");
        assert!(r.items[0].detail.as_deref().unwrap().starts_with(AD_SOURCE));
        assert_eq!(updates(&h, f), 1);

        // Offline: the last known set stays.
        let r = h.run_with(&TrustedRoots, None, None);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(h.file(&path).is_some(), "{f:?}: kept offline");
        // AD reachable but the read fails: kept, with a warning.
        let r = h.run_with(&TrustedRoots, Some(&Ad::default()), None);
        assert!(h.file(&path).is_some(), "{f:?}: kept on a read error");
        assert!(r.warnings.iter().any(|w| w.contains("keeping the last known set")), "{:?}", r.warnings);
        assert_eq!(updates(&h, f), 1);

        // Disabled: removed, also offline afterwards.
        h.disable("EnterpriseRoots");
        h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(h.file(&path).is_none(), "{f:?}: removed when Disabled");
        assert_eq!(updates(&h, f), 2);
        h.run_with(&TrustedRoots, None, None);
        assert!(h.file(&path).is_none());

        // Enabled again, then the CA is unpublished from AD: removed.
        h.clear();
        h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(h.file(&path).is_some());
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(&path).is_none(), "{f:?}: unpublished from AD");
        assert_eq!(updates(&h, f), 4);
    }
}

/// AC4: the same CA from a GPO and from AD is one anchor, with both sources.
#[test]
fn ac4_a_root_from_a_gpo_and_ad_is_one_file() {
    let mut h = harness(Fam::Debian);
    gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
    let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![ROOT, ENTERPRISE]), ntauth: None }), None);
    assert_eq!(r.items.len(), 2);
    let root = r.items.iter().find(|i| i.name == "CN=lgp test root CA,O=example").unwrap();
    assert_eq!(root.gpo, "PKI Roots");
    assert_eq!(root.detail.as_deref(), Some(format!("{AD_SOURCE}, thumbprint {ROOT_SHA1}").as_str()));
    let files: Vec<String> = h.state.owned_by("trusted-roots");
    assert_eq!(files, [anchor(Fam::Debian, ROOT_SHA1), anchor(Fam::Debian, ENTERPRISE_SHA1)]);
}

/// AC5: `SmartcardNtAuth` Enabled writes lgp-ntauth.pem and points SSSD's
/// `pam_cert_db_path` at it (a conf.d snippet: sssd.conf is not edited); revert
/// removes both and leaves sssd.conf as it was.
#[test]
fn ac5_ntauth_writes_the_pem_and_sets_pam_cert_db_path_when_free() {
    for f in FAMILIES {
        let mut h = harness(f);
        install(&h.sys, "sssd");
        h.put(SSSD_CONF, JOIN_SSSD_CONF);
        h.put("/etc/sssd/conf.d/90-lgp-logon.conf", "[domain/corp.example.com]\nad_access_filter = (cn=x)\n");
        h.put("/etc/sssd/pki/sssd_auth_ca_db.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        h.enable("SmartcardNtAuth", &[]);
        let ad = Ad { roots: Some(Vec::new()), ntauth: Some(vec![ENTERPRISE, ROOT, LEAF]) };
        let r = h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(r.warnings.iter().any(|w| w.contains("/etc/sssd/pki/sssd_auth_ca_db.pem is not empty")), "{:?}", r.warnings);
        assert_eq!(r.status, CseStatus::Ok, "{f:?}: {:?}", r.detail);
        let pem = h.file(NTAUTH_PEM).unwrap();
        assert_eq!(pem.matches("-----BEGIN CERTIFICATE-----").count(), 2, "the leaf is refused");
        assert!(r.warnings.iter().any(|w| w.contains("NTAuth") && w.contains(LEAF_SHA1)), "{:?}", r.warnings);
        let conf = h.file(NTAUTH_CONF).unwrap();
        assert!(conf.ends_with(&format!("[pam]\npam_cert_db_path = {NTAUTH_PEM}\n")), "{conf}");
        assert_eq!(std::fs::metadata(h.sys.path(NTAUTH_CONF)).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777).unwrap(), 0o600);
        assert!(h.fake.ran("systemctl try-restart sssd"));
        assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);
        assert_eq!(r.items.iter().filter(|i| i.kind == "NTAuth CA").count(), 2);
        assert_eq!(updates(&h, f), 0, "the NTAuth store is not the system trust store");

        // Offline: kept, no restart.
        let restarts = h.fake.commands().iter().filter(|c| c.as_str() == "systemctl try-restart sssd").count();
        h.run_with(&TrustedRoots, None, None);
        assert!(h.file(NTAUTH_PEM).is_some() && h.file(NTAUTH_CONF).is_some());
        assert_eq!(h.fake.commands().iter().filter(|c| c.as_str() == "systemctl try-restart sssd").count(), restarts);

        // Not configured: reverted, sssd.conf as it was, SSSD restarted.
        h.clear();
        h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(h.file(NTAUTH_PEM).is_none() && h.file(NTAUTH_CONF).is_none(), "{f:?}");
        assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);
        assert!(h.file("/etc/sssd/conf.d/90-lgp-logon.conf").is_some());
        assert_eq!(h.fake.commands().iter().filter(|c| c.as_str() == "systemctl try-restart sssd").count(), restarts + 1);
        assert!(!state::holds_records(h.state.cse.get("trusted-roots").unwrap_or(&serde_json::Value::Null)));
    }
}

/// AC5: an admin's `pam_cert_db_path` (sssd.conf or another snippet) is left alone, with a warning.
#[test]
fn ac5_an_admin_pam_cert_db_path_is_left_alone() {
    for (file, text) in [
        (SSSD_CONF, format!("{JOIN_SSSD_CONF}\n[pam]\npam_cert_db_path = /etc/sssd/pki/sssd_auth_ca_db.pem\n")),
        ("/etc/sssd/conf.d/50-smartcard.conf", "[PAM]\nPAM_CERT_DB_PATH = /etc/pki/smartcard.pem\n".to_owned()),
    ] {
        let mut h = harness(Fam::RedHat);
        install(&h.sys, "sssd");
        if file != SSSD_CONF {
            h.put(SSSD_CONF, JOIN_SSSD_CONF);
        }
        h.put(file, &text);
        let before = h.file(SSSD_CONF).unwrap();
        h.enable("SmartcardNtAuth", &[]);
        let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(Vec::new()), ntauth: Some(vec![ENTERPRISE]) }), None);
        assert!(r.warnings.iter().any(|w| w.contains("pam_cert_db_path is already set in") && w.contains(file)), "{:?}", r.warnings);
        assert!(h.file(NTAUTH_CONF).is_none(), "{file}");
        assert_eq!(h.file(SSSD_CONF).unwrap(), before);
        assert_eq!(h.file(file).unwrap(), text);
        h.clear();
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(NTAUTH_PEM).is_none());
        assert_eq!(h.file(SSSD_CONF).unwrap(), before);
        assert_eq!(h.file(file).unwrap(), text);
    }
}

/// AC4 (issue #168): an admin's `pam_cert_db_path` is looked for only in the
/// files SSSD reads ([`sssd_config::config_files`]): not in a hidden snippet, a
/// folder named `*.conf`, or lgp's own [`NTAUTH_CONF`].
#[test]
fn ac4_admin_cert_db_path_reads_only_the_files_sssd_reads() {
    let h = harness(Fam::RedHat);
    let sets = "[pam]\npam_cert_db_path = /etc/pki/smartcard.pem\n";
    h.put("/etc/sssd/conf.d/.50-smartcard.conf", sets);
    h.put(NTAUTH_CONF, sets);
    std::fs::create_dir_all(h.sys.path("/etc/sssd/conf.d/60-folder.conf")).unwrap();
    assert_eq!(admin_cert_db_path(&h.sys), None);
    h.put("/etc/sssd/conf.d/50-smartcard.conf", sets);
    assert_eq!(admin_cert_db_path(&h.sys).as_deref(), Some("/etc/sssd/conf.d/50-smartcard.conf"));
}

/// The PEM SSSD reads for smart-card logon, with `pam_cert_db_path` still
/// pointing at it, holding no certificate; and the warning saying so.
fn assert_ntauth_trusts_nothing(h: &Harness, r: &crate::cse::CseResult, what: &str) {
    let pem = h.file(NTAUTH_PEM).unwrap_or_else(|| panic!("{what}: no {NTAUTH_PEM}"));
    assert!(!pem.contains("-----BEGIN"), "{what}: {pem}");
    assert!(pem.lines().all(|l| l.starts_with('#')), "{what}: {pem}");
    let conf = h.file(NTAUTH_CONF).unwrap_or_else(|| panic!("{what}: no {NTAUTH_CONF}"));
    assert!(conf.ends_with(&format!("[pam]\npam_cert_db_path = {NTAUTH_PEM}\n")), "{what}: {conf}");
    assert!(
        r.warnings.iter().any(|w| w.contains("the NTAuth store has no certificate to trust") && w.contains("refuses smart-card logon")),
        "{what}: {:?}",
        r.warnings
    );
    assert_eq!(r.status, CseStatus::Ok, "{what}: {:?}", r.detail);
    assert_eq!(r.items.iter().filter(|i| i.kind == "NTAuth CA").count(), 0, "{what}");
}

/// REV-trusted-roots-1: an NTAuth store emptied, or whose only CA expired, keeps
/// SSSD on lgp's PEM, which then holds no certificate: smart-card logon is
/// refused, as on Windows. Dropping the snippet would make SSSD trust its default
/// database (here non-empty) again.
#[test]
fn ntauth_with_no_certificate_to_trust_keeps_sssd_on_an_empty_pem() {
    for f in FAMILIES {
        for (what, emptied) in [("store emptied", Vec::new()), ("only CA expired", vec![EXPIRED])] {
            let mut h = harness(f);
            install(&h.sys, "sssd");
            h.put(SSSD_CONF, JOIN_SSSD_CONF);
            h.put("/etc/sssd/pki/sssd_auth_ca_db.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
            h.enable("SmartcardNtAuth", &[]);
            h.run_with(&TrustedRoots, Some(&Ad { roots: Some(Vec::new()), ntauth: Some(vec![ENTERPRISE]) }), None);
            assert_eq!(pem_sha1(&h, NTAUTH_PEM), ENTERPRISE_SHA1);
            let restarts = h.fake.commands().iter().filter(|c| c.as_str() == "systemctl try-restart sssd").count();

            let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(Vec::new()), ntauth: Some(emptied.clone()) }), None);
            assert_ntauth_trusts_nothing(&h, &r, what);
            if !emptied.is_empty() {
                assert!(r.warnings.iter().any(|w| w.contains("NTAuth certificate is not trusted") && w.contains(EXPIRED_SHA1)), "{:?}", r.warnings);
            }
            assert_eq!(
                h.fake.commands().iter().filter(|c| c.as_str() == "systemctl try-restart sssd").count(),
                restarts + 1,
                "{what}: SSSD reads the emptied PEM"
            );
            assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);

            // The store has a CA again: SSSD trusts it.
            h.run_with(&TrustedRoots, Some(&Ad { roots: Some(Vec::new()), ntauth: Some(vec![ROOT]) }), None);
            assert_eq!(pem_sha1(&h, NTAUTH_PEM), ROOT_SHA1, "{what}");
            assert!(h.file(NTAUTH_CONF).is_some());

            // Not configured still removes both files.
            h.clear();
            h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
            assert!(h.file(NTAUTH_PEM).is_none() && h.file(NTAUTH_CONF).is_none(), "{f:?} {what}");
            assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);
        }
    }
}

/// The first refresh with an empty NTAuth store writes the empty PEM and the
/// snippet too; Disabled and `lgp leave` remove both.
#[test]
fn ntauth_empty_at_the_first_refresh_trusts_no_smart_card_ca() {
    for f in FAMILIES {
        let mut h = harness(f);
        install(&h.sys, "sssd");
        h.put(SSSD_CONF, JOIN_SSSD_CONF);
        h.enable("SmartcardNtAuth", &[]);
        let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert_ntauth_trusts_nothing(&h, &r, "first refresh");
        assert!(h.fake.ran("systemctl try-restart sssd"));

        h.clear();
        h.disable("SmartcardNtAuth");
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(NTAUTH_PEM).is_none() && h.file(NTAUTH_CONF).is_none(), "{f:?}: Disabled");

        h.clear();
        h.enable("SmartcardNtAuth", &[]);
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(NTAUTH_PEM).is_some() && h.file(NTAUTH_CONF).is_some());
        h.target.leaving = true;
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(NTAUTH_PEM).is_none() && h.file(NTAUTH_CONF).is_none(), "{f:?}: leave");
        assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);
    }
}

/// An empty NTAuth store with an admin's `pam_cert_db_path`: the admin's setting
/// still wins (with its warning), and lgp's PEM, for it to point at, holds no certificate.
#[test]
fn ntauth_empty_leaves_an_admin_pam_cert_db_path_alone() {
    let mut h = harness(Fam::Debian);
    install(&h.sys, "sssd");
    let text = format!("{JOIN_SSSD_CONF}\n[pam]\npam_cert_db_path = /etc/sssd/pki/sssd_auth_ca_db.pem\n");
    h.put(SSSD_CONF, &text);
    h.enable("SmartcardNtAuth", &[]);
    let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
    assert!(r.warnings.iter().any(|w| w.contains("pam_cert_db_path is already set in") && w.contains(SSSD_CONF)), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.contains("the NTAuth store has no certificate to trust")), "{:?}", r.warnings);
    assert!(h.file(NTAUTH_CONF).is_none());
    assert!(!h.file(NTAUTH_PEM).unwrap().contains("-----BEGIN"));
    assert_eq!(h.file(SSSD_CONF).unwrap(), text);
}

/// Without SSSD nothing is written, whatever the NTAuth store holds.
#[test]
fn ntauth_without_sssd_writes_nothing() {
    for ntauth in [Vec::new(), vec![ENTERPRISE]] {
        let mut h = harness(Fam::Debian);
        h.enable("SmartcardNtAuth", &[]);
        let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(Vec::new()), ntauth: Some(ntauth) }), None);
        assert!(r.warnings.iter().any(|w| w.contains("SSSD is not installed")), "{:?}", r.warnings);
        assert!(h.file(NTAUTH_PEM).is_none() && h.file(NTAUTH_CONF).is_none());
    }
}

/// AC6: CA files in the anchor directories that lgp did not write are never
/// touched, also when lgp removes its own beside them.
#[test]
fn ac6_admin_ca_files_are_never_touched() {
    for f in FAMILIES {
        let mut h = harness(f);
        let admin: Vec<(String, &str)> = match f {
            Fam::Debian => vec![
                ("/usr/local/share/ca-certificates/corp-root.crt".into(), "admin root\n"),
                ("/usr/local/share/ca-certificates/lgp/admin.crt".into(), "admin, in lgp's directory\n"),
            ],
            _ => vec![(format!("{}/corp-root.pem", anchor_dir(f)), "admin root\n"), (format!("{}/lgp-notes.txt", anchor_dir(f)), "admin\n")],
        };
        for (p, t) in &admin {
            h.put(p, t);
        }
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![ENTERPRISE]), ntauth: None }), None);
        assert!(h.file(&anchor(f, ROOT_SHA1)).is_some() && h.file(&anchor(f, ENTERPRISE_SHA1)).is_some());
        h.clear();
        h.disable("EnterpriseRoots");
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        assert!(h.file(&anchor(f, ROOT_SHA1)).is_none() && h.file(&anchor(f, ENTERPRISE_SHA1)).is_none());
        for (p, t) in &admin {
            assert_eq!(h.file(p).as_deref(), Some(*t), "{f:?}: {p}");
        }
    }
}

/// AC7: `lgp leave` (every CSE with no settings, leaving) removes every lgp root,
/// GPO and AD alike, and the NTAuth files, runs the update tool, and leaves no
/// record behind; `lgp result` lists each root with its subject, thumbprint and source.
#[test]
fn ac7_leave_removes_every_root_and_result_lists_them() {
    for f in FAMILIES {
        let mut h = harness(f);
        install(&h.sys, "sssd");
        h.put(SSSD_CONF, JOIN_SSSD_CONF);
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.enable("SmartcardNtAuth", &[]);
        let r = h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![ENTERPRISE]), ntauth: Some(vec![ENTERPRISE]) }), None);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);

        let shown = rsop::render(
            &Rsop {
                schema_version: crate::rsop::SchemaVersion,
                scope: Scope::Machine,
                principal: "LINUX01$".into(),
                principal_dn: None,
                principal_sid: None,
                sids: Vec::new(),
                time: "2026-12-10 12:00:00 +00:00".into(),
                online: true,
                dc: Some("dc1.corp.example.com".into()),
                site: None,
                link: None,
                applied: Vec::new(),
                denied: Vec::new(),
                extensions: vec![r],
                settings: Vec::new(),
                native: Default::default(),
                errors: Vec::new(),
                dry_run: false,
                watch_fingerprint: None,
                watch_user_ticket: false,
                watch_read_at: None,
            },
            false,
        );
        assert!(shown.contains(&format!("Trusted root \"CN=lgp test root CA,O=example\" [GPO PKI Roots]: thumbprint {ROOT_SHA1}")), "{shown}");
        assert!(shown.contains(&format!("Trusted root \"CN=lgp test enterprise CA,O=example\": {AD_SOURCE}, thumbprint {ENTERPRISE_SHA1}")), "{shown}");
        assert!(shown.contains("NTAuth CA \"CN=lgp test enterprise CA,O=example\": smart-card logon (SSSD)"), "{shown}");

        let before = updates(&h, f);
        h.clear();
        h.target.leaving = true;
        let r = h.run_with(&TrustedRoots, None, None);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        for p in [anchor(f, ROOT_SHA1), anchor(f, ENTERPRISE_SHA1), NTAUTH_PEM.into(), NTAUTH_CONF.into()] {
            assert!(h.file(&p).is_none(), "{f:?}: {p} left after leave");
        }
        assert_eq!(updates(&h, f), before + 1, "{f:?}");
        assert!(h.state.files.is_empty(), "{:?}", h.state.files);
        assert!(!state::holds_records(h.state.cse.get("trusted-roots").unwrap_or(&serde_json::Value::Null)), "leave would stop on a record");
        assert_eq!(h.file(SSSD_CONF).unwrap(), JOIN_SSSD_CONF);
    }
}

/// The directories the distribution's packages make, before lgp runs.
fn system_dirs(h: &Harness, f: Fam) {
    let dir = match f {
        Fam::Debian => "/usr/local/share/ca-certificates",
        _ => anchor_dir(f),
    };
    std::fs::create_dir_all(h.sys.path(dir)).unwrap();
}

/// AC7 (lab, Ubuntu 24.04): lgp's folder, removed by Disabled and made again by a
/// later refresh with several roots, goes at `lgp leave`. On Rocky the anchors
/// directory was there before lgp, so it stays.
#[test]
fn ac7_leave_removes_the_folder_lgp_made_again() {
    for f in FAMILIES {
        let mut h = harness(f);
        system_dirs(&h, f);
        let ad = Ad { roots: Some(vec![ENTERPRISE]), ntauth: None };
        h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(h.file(&anchor(f, ENTERPRISE_SHA1)).is_some());
        h.disable("EnterpriseRoots");
        h.run_with(&TrustedRoots, Some(&ad), None);
        if f == Fam::Debian {
            assert!(!h.sys.exists(DEBIAN_DIR), "Disabled removes lgp's folder");
        }

        // Not Configured, with a GPO root too: the folder is made again for two files.
        h.clear();
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.run_with(&TrustedRoots, Some(&ad), None);
        assert!(h.file(&anchor(f, ROOT_SHA1)).is_some() && h.file(&anchor(f, ENTERPRISE_SHA1)).is_some());

        h.clear();
        h.target.leaving = true;
        let r = h.run_with(&TrustedRoots, None, None);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.state.files.is_empty() && h.state.made_dirs.is_empty(), "{f:?}: {:?}", h.state.made_dirs);
        match f {
            Fam::Debian => {
                assert!(!h.sys.exists(DEBIAN_DIR), "leave removes the folder lgp made");
                assert!(h.sys.exists("/usr/local/share/ca-certificates"), "it was there before");
            }
            _ => assert!(h.sys.exists(anchor_dir(f)), "it was there before"),
        }
    }
}

/// AC6/AC7: an admin's file in lgp's folder keeps the folder and the file at
/// `lgp leave`; a folder that was there before lgp stays, also when empty.
#[test]
fn ac7_leave_keeps_a_folder_with_an_admin_file_or_made_before() {
    for f in FAMILIES {
        let mut h = harness(f);
        system_dirs(&h, f);
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![ENTERPRISE]), ntauth: None }), None);
        let admin = format!("{}/admin-root.crt", anchor_dir(f));
        h.put(&admin, "admin root\n");
        h.clear();
        h.target.leaving = true;
        assert_eq!(h.run_with(&TrustedRoots, None, None).status, CseStatus::Ok);
        assert!(h.file(&anchor(f, ROOT_SHA1)).is_none() && h.file(&anchor(f, ENTERPRISE_SHA1)).is_none(), "{f:?}");
        assert_eq!(h.file(&admin).as_deref(), Some("admin root\n"), "{f:?}");
        assert!(h.state.made_dirs.is_empty(), "{f:?}: {:?}", h.state.made_dirs);
    }

    // lgp's Debian folder, made by the admin before lgp: it stays, empty.
    let mut h = harness(Fam::Debian);
    std::fs::create_dir_all(h.sys.path(DEBIAN_DIR)).unwrap();
    gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
    h.run_with(&TrustedRoots, Some(&Ad { roots: Some(vec![ENTERPRISE]), ntauth: None }), None);
    h.clear();
    h.target.leaving = true;
    h.run_with(&TrustedRoots, None, None);
    assert!(h.file(&anchor(Fam::Debian, ROOT_SHA1)).is_none());
    assert!(h.sys.exists(DEBIAN_DIR), "the admin made it");
}

#[test]
fn unsupported_distributions_add_nothing() {
    let mut h = harness(Fam::Debian);
    h.distro = Distro::from_os_release("ID=alpine");
    gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
    let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
    assert_eq!(r.status, CseStatus::NotApplicable);
    assert!(h.state.files.is_empty());
    assert!(!h.fake.ran("update-ca"));
}

#[test]
fn enterprise_roots_policy_is_on_unless_disabled() {
    let mut h = harness(Fam::Debian);
    h.enable("EnterpriseRoots", &[]);
    let ad = Ad { roots: Some(vec![ENTERPRISE]), ntauth: None };
    h.run_with(&TrustedRoots, Some(&ad), None);
    assert!(h.file(&anchor(Fam::Debian, ENTERPRISE_SHA1)).is_some());
}

/// AC3: a GPO root whose "Certificate purposes" restrict it (property 9, "Enable
/// only the following purposes"; property 122, purposes disabled) is refused with a
/// warning naming the GPO and thumbprint: the system trust store would trust it for
/// every purpose.
#[test]
fn ac3_purpose_restricted_gpo_roots_are_refused() {
    for f in FAMILIES {
        for (blob, prop) in [(ROOT_EKU_BLOB, "property 9"), (ROOT_DISALLOWED_BLOB, "property 122")] {
            let mut h = harness(f);
            gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob.to_vec());
            let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
            assert_eq!(r.status, CseStatus::Ok);
            assert!(r.warnings.iter().any(|w| w.contains("GPO \"PKI Roots\"") && w.contains(ROOT_SHA1) && w.contains(prop)), "{f:?} {prop}: {:?}", r.warnings);
            assert!(h.file(&anchor(f, ROOT_SHA1)).is_none(), "{f:?} {prop}");
            assert_eq!(updates(&h, f), 0);
        }
    }
}

/// AC3: a CA that is not valid yet is refused with a warning that says from when;
/// every refresh checks it again, so it is trusted once it is valid.
#[test]
fn ac3_a_ca_not_valid_yet_is_skipped_with_a_warning() {
    let mut h = harness(Fam::Debian);
    gpo_root(&mut h, "PKI Roots", FUTURE_SHA1, blob(FUTURE));
    let r = h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
    assert!(r.warnings.iter().any(|w| w.contains("PKI Roots") && w.contains(FUTURE_SHA1) && w.contains("not valid yet")), "{:?}", r.warnings);
    assert!(h.state.files.is_empty());
}

/// AC7: when the update tool fails during `lgp leave`, the roots may still be in the
/// bundle: the state keeps a record leave waits for, naming what to run, and the
/// next leave runs the tool again and finishes.
#[test]
fn ac7_a_failed_update_during_leave_is_a_leftover() {
    for f in FAMILIES {
        let mut h = harness(f);
        gpo_root(&mut h, "PKI Roots", ROOT_SHA1, blob(ROOT));
        h.run_with(&TrustedRoots, Some(&no_ad_roots()), None);
        h.clear();
        h.target.leaving = true;
        h.fake.respond(update_tool(f), 1, "update failed");
        let r = h.run_with(&TrustedRoots, None, None);
        assert_eq!(r.status, CseStatus::Error, "{f:?}");
        assert!(h.file(&anchor(f, ROOT_SHA1)).is_none());
        let st = h.state.cse.get("trusted-roots").cloned().unwrap_or_default();
        assert!(state::holds_records(&st), "{f:?}: leave must not delete the state: {st}");
        let why = pending_update(&st).unwrap();
        assert!(why.contains(&format!("run `sudo {}`", update_tool(f))), "{why}");

        h.fake.respond(update_tool(f), 0, "");
        let r = h.run_with(&TrustedRoots, None, None);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(!state::holds_records(h.state.cse.get("trusted-roots").unwrap_or(&serde_json::Value::Null)));
    }
}
