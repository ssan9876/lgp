//! Trusted root certificates: the system trust store gets the root CAs a Windows
//! domain member would trust.
//!
//! * GPO roots: Computer Configuration > Windows Settings > Security Settings >
//!   Public Key Policies > Trusted Root Certification Authorities, which GPMC
//!   stores in Registry.pol ([`lgp_core::certblob`]), merged across GPOs like any
//!   registry policy.
//! * AD enterprise roots: `CN=Certification Authorities` in Public Key Services,
//!   trusted by default as on Windows; Linux > `EnterpriseRoots` Disabled turns
//!   them off. Offline, the set last read stays.
//! * NTAuth (opt-in, `SmartcardNtAuth`): `CN=NTAuthCertificates` becomes SSSD's
//!   smart-card CA database, through a conf.d snippet, never sssd.conf itself.
//!
//! Every certificate goes through [`accept`] before a file is written for it:
//! it is the only way to an [`Accepted`] value, and only an `Accepted` becomes a
//! trust-store file. lgp writes its own files only (through `sync_files`), so an
//! admin's CA files beside them are never touched.

use super::gpp::{ItemOutcome, ItemResult};
use super::{header, Cse, CseCtx, Outcome};
use crate::distro::{Distro, Family};
use crate::source::PkiStore;
use crate::state::{self, DesiredFile};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use base64::Engine;
use lgp_core::certblob::{self, root_thumbprint, unsupported_property, CertBlob, BLOB_VALUE};
use lgp_core::gpo::Scope;
use lgp_core::inifile::Ini;
use lgp_core::registry::PolicyRegistry;
use lgp_core::regpol::RegValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Debian/Ubuntu: `update-ca-certificates` reads `*.crt` below `/usr/local/share/ca-certificates`.
pub const DEBIAN_DIR: &str = "/usr/local/share/ca-certificates/lgp";
/// RHEL/Rocky/Fedora: `update-ca-trust` reads the anchors directory.
pub const REDHAT_DIR: &str = "/etc/pki/ca-trust/source/anchors";
/// SUSE/openSUSE: `update-ca-certificates` (p11-kit underneath) reads this one.
pub const SUSE_DIR: &str = "/etc/pki/trust/anchors";
/// Arch: `update-ca-trust` reads this one.
pub const ARCH_DIR: &str = "/etc/ca-certificates/trust-source/anchors";
/// The NTAuth store as SSSD's smart-card CA database.
pub const NTAUTH_PEM: &str = "/etc/sssd/pki/lgp-ntauth.pem";
/// The SSSD snippet that points `pam_cert_db_path` at [`NTAUTH_PEM`].
pub const NTAUTH_CONF: &str = "/etc/sssd/conf.d/90-lgp-ntauth.conf";
/// The files of the NTAuth store have their own owner, so that a change to them
/// restarts SSSD and a change to the trust store runs its update tool, each alone.
const NTAUTH_OWNER: &str = "trusted-roots-ntauth";
/// Where `lgp result` says an enterprise root came from.
pub const AD_SOURCE: &str = "AD enterprise root";

const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
const SSSD_CONF_D: &str = "/etc/sssd/conf.d";
/// SSSD's own smart-card CA database, used when `pam_cert_db_path` is not set.
const SSSD_DEFAULT_CA_DB: &str = "/etc/sssd/pki/sssd_auth_ca_db.pem";

/// A certificate that passed every check of [`accept`]. Only `accept` makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    der: Vec<u8>,
    thumbprint: String,
    subject: String,
}

impl Accepted {
    /// SHA-1 of the DER, lower-case hex.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The subject, RFC 2253.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn pem(&self) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            s.push_str(&String::from_utf8_lossy(line));
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s
    }
}

/// The rule for "untrusted input becomes trusted state": `der` is trusted only if
/// OpenSSL parses it as a DER certificate, its SHA-1 (`sha1sum`) is
/// `expected_thumbprint` when one is given (the registry key a GPO stores it
/// under), it is a CA (basicConstraints CA:TRUE) and it is valid now (not before
/// its notBefore, not after its notAfter). `properties` are the ids stored with it
/// in a GPO's blob (none for a certificate from AD): one that restricts how Windows
/// trusts it ([`unsupported_property`]) refuses it, because the system trust store
/// would trust it for everything. A tool that is missing or fails refuses the
/// certificate.
pub fn accept(sys: &Sys, der: &[u8], expected_thumbprint: Option<&str>, properties: &[u32]) -> Result<Accepted> {
    if der.is_empty() {
        bail!("the certificate is empty");
    }
    if let Some((id, why)) = unsupported_property(properties) {
        bail!("its blob carries property {id}: {why}");
    }
    let tool = |program: &str, args: &[&str]| Cmd::new(program).args(args.iter().copied()).stdin(der.to_vec()).clean_env().timeout_secs(30);
    let out = sys.query(tool("sha1sum", &[]))?;
    let thumbprint = out.stdout.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
    if !out.ok() || thumbprint.len() != 40 || !thumbprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("cannot compute its SHA-1: {}", out.error_text());
    }
    if let Some(expected) = expected_thumbprint {
        let expected: String = expected.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
        if expected != thumbprint {
            bail!("its SHA-1 is {thumbprint}, not the thumbprint it is stored under");
        }
    }
    // OpenSSL reads the first DER element and may ignore what follows; the file lgp
    // writes holds all of `der`, so it must be exactly the element OpenSSL checks.
    if der[0] != 0x30 || der_element_len(der) != Some(der.len()) {
        bail!("certificate {thumbprint} does not parse as a DER certificate: it is not exactly one DER SEQUENCE");
    }
    let out = sys.query(tool("openssl", &["x509", "-inform", "DER", "-noout", "-subject", "-nameopt", "RFC2253", "-ext", "basicConstraints", "-startdate"]))?;
    let subject = out.stdout.lines().find_map(|l| l.strip_prefix("subject=")).map(|s| s.trim().to_owned());
    let Some(subject) = subject.filter(|_| out.ok()) else {
        bail!("certificate {thumbprint} does not parse as a DER certificate: {}", out.error_text());
    };
    if !is_ca(&out.stdout) {
        bail!("certificate {thumbprint} ({subject}) is not a CA (basicConstraints CA:TRUE)");
    }
    match out.stdout.lines().find_map(|l| l.strip_prefix("notBefore=")).and_then(openssl_time) {
        None => bail!("certificate {thumbprint} ({subject}): cannot read its notBefore date"),
        Some(t) if t > chrono::Utc::now() => {
            bail!(
                "certificate {thumbprint} ({subject}) is not valid yet (from {}): it is trusted at the first refresh after that",
                t.format("%Y-%m-%d %H:%M UTC")
            )
        }
        Some(_) => {}
    }
    let out = sys.query(tool("openssl", &["x509", "-inform", "DER", "-noout", "-checkend", "0"]))?;
    if !out.ok() {
        bail!("certificate {thumbprint} ({subject}) has expired");
    }
    Ok(Accepted { der: der.to_vec(), thumbprint, subject })
}

/// The length of the DER element `der` starts with (tag, length, contents), if its
/// length field is DER: definite, minimal (the short form below 128, no leading
/// zero byte in the long form) and at most four length bytes.
fn der_element_len(der: &[u8]) -> Option<usize> {
    let first = *der.get(1)?;
    if first < 0x80 {
        return Some(2 + first as usize);
    }
    let n = (first & 0x7F) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let bytes = der.get(2..2 + n)?;
    let len = bytes.iter().fold(0usize, |a, &b| (a << 8) | b as usize);
    if bytes[0] == 0 || len < 0x80 {
        return None;
    }
    (2 + n).checked_add(len)
}

/// A time as `openssl x509 -startdate` prints it (`Jan  1 00:00:00 2099 GMT`).
fn openssl_time(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let words: Vec<&str> = s.split_whitespace().collect();
    let (gmt, rest) = words.split_last()?;
    if *gmt != "GMT" {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(&rest.join(" "), "%b %d %H:%M:%S %Y").ok().map(|t| t.and_utc())
}

/// Whether `openssl x509 -ext basicConstraints` printed CA:TRUE: the value is the
/// line after the extension's own header line.
fn is_ca(text: &str) -> bool {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim_start().starts_with("X509v3 Basic Constraints") {
            return lines.next().is_some_and(|v| v.split(',').next().map(str::trim) == Some("CA:TRUE"));
        }
    }
    false
}

/// The distribution's system trust store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustStore {
    Debian,
    RedHat,
    Suse,
    Arch,
}

impl TrustStore {
    fn of(distro: &Distro) -> Option<TrustStore> {
        match distro.family {
            Family::Debian => Some(TrustStore::Debian),
            Family::RedHat => Some(TrustStore::RedHat),
            Family::Suse => Some(TrustStore::Suse),
            Family::Arch => Some(TrustStore::Arch),
            Family::Unknown => None,
        }
    }

    fn path(self, thumbprint: &str) -> String {
        match self {
            TrustStore::Debian => format!("{DEBIAN_DIR}/{thumbprint}.crt"),
            TrustStore::RedHat => format!("{REDHAT_DIR}/lgp-{thumbprint}.pem"),
            TrustStore::Suse => format!("{SUSE_DIR}/lgp-{thumbprint}.pem"),
            TrustStore::Arch => format!("{ARCH_DIR}/lgp-{thumbprint}.pem"),
        }
    }

    fn update(self) -> Cmd {
        match self {
            TrustStore::Debian | TrustStore::Suse => Cmd::new("update-ca-certificates"),
            TrustStore::RedHat | TrustStore::Arch => Cmd::new("update-ca-trust").arg("extract"),
        }
        .timeout_secs(300)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RootsState {
    /// The enterprise roots last read from AD (DER, base64): trusted while offline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    enterprise: Vec<String>,
    /// The NTAuth store last read from AD (DER, base64).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    ntauth: Vec<String>,
    /// The update tool's command line, while it has not succeeded since the anchors
    /// changed. Without it a failed update would never be retried, because the files
    /// do not change again; and it is a record `lgp leave` waits for, because until
    /// the tool runs the trust store still trusts the roots lgp removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    update_pending: Option<String>,
}

/// What `lgp leave` names when the trust store's update tool has not succeeded
/// since lgp changed its root CAs (`state` is this CSE's state).
pub fn pending_update(state: &serde_json::Value) -> Option<String> {
    let cmd = state.get("update_pending")?.as_str()?;
    Some(format!("the system trust store may still trust the root CAs lgp removed: `{cmd}` failed; run `sudo {cmd}` once it works"))
}

/// A trusted root and where it came from.
struct Root {
    cert: Accepted,
    gpos: Vec<String>,
    from_ad: bool,
}

/// The GPO roots in the merged registry: (thumbprint, GPO name, blob or why not).
fn gpo_roots(reg: &PolicyRegistry) -> Vec<(String, String, Result<CertBlob, String>)> {
    let mut out = Vec::new();
    for s in reg.iter() {
        let Some(thumb) = root_thumbprint(&s.key) else { continue };
        if !s.name.eq_ignore_ascii_case(BLOB_VALUE) {
            continue;
        }
        let der = match &s.value {
            RegValue::Binary(blob) => certblob::parse(blob).map_err(|e| e.to_string()),
            other => Err(format!("its Blob is not REG_BINARY ({})", other.display())),
        };
        out.push((thumb, s.source.gpo_name.clone(), der));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The certificates of `store`: read from AD when the directory is reachable,
/// otherwise (or when the read fails) the set last read.
fn read_store(ctx: &mut CseCtx, store: PkiStore, last: &[String], what: &str) -> Vec<String> {
    let Some(dir) = ctx.directory else { return last.to_vec() };
    match dir.pki_certificates(store) {
        Ok(certs) => certs.iter().map(|c| base64::engine::general_purpose::STANDARD.encode(c)).collect(),
        Err(e) => {
            ctx.warnings.push(format!("cannot read the {what} from Active Directory ({e:#}); keeping the last known set"));
            last.to_vec()
        }
    }
}

/// The file (sssd.conf or a conf.d snippet other than lgp's) that sets
/// `pam_cert_db_path` in `[pam]`, if one does.
fn admin_cert_db_path(sys: &Sys) -> Option<String> {
    let mut files = vec![SSSD_CONF.to_owned()];
    if let Ok(entries) = std::fs::read_dir(sys.path(SSSD_CONF_D)) {
        let mut names: Vec<String> =
            entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".conf") && !n.starts_with('.')).collect();
        names.sort();
        files.extend(names.into_iter().map(|n| format!("{SSSD_CONF_D}/{n}")).filter(|p| p != NTAUTH_CONF));
    }
    files.into_iter().find(|f| {
        let text = sys.read_string_opt(f).ok().flatten().unwrap_or_default();
        Ini::parse(&text).sections.iter().any(|(s, kv)| s.eq_ignore_ascii_case("pam") && kv.iter().any(|(k, _)| k.eq_ignore_ascii_case("pam_cert_db_path")))
    })
}

pub struct TrustedRoots;

impl Cse for TrustedRoots {
    fn id(&self) -> &'static str {
        "trusted-roots"
    }
    fn name(&self) -> &'static str {
        "Trusted Root Certificates"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut st: RootsState = ctx.state.cse_get(self.id())?;
        let leaving = ctx.target.leaving;
        let b64 = base64::engine::general_purpose::STANDARD;

        let mut roots: BTreeMap<String, Root> = BTreeMap::new();
        for (thumb, gpo, der) in gpo_roots(ctx.settings.reg) {
            match der.and_then(|b| accept(ctx.sys, &b.der, Some(&thumb), &b.properties).map_err(|e| format!("{e:#}"))) {
                Ok(cert) => roots.entry(cert.thumbprint().to_owned()).or_insert(Root { cert, gpos: Vec::new(), from_ad: false }).gpos.push(gpo),
                Err(e) => ctx.warnings.push(format!("GPO \"{gpo}\": root certificate {thumb} is not trusted: {e}")),
            }
        }

        let enterprise = !leaving && !ctx.settings.policy("EnterpriseRoots").disabled();
        st.enterprise = if enterprise { read_store(ctx, PkiStore::RootCas, &st.enterprise, "enterprise root CAs") } else { Vec::new() };
        for der in st.enterprise.iter().filter_map(|c| b64.decode(c).ok()) {
            match accept(ctx.sys, &der, None, &[]) {
                Ok(cert) => roots.entry(cert.thumbprint().to_owned()).or_insert(Root { cert, gpos: Vec::new(), from_ad: false }).from_ad = true,
                Err(e) => ctx.warnings.push(format!("{AD_SOURCE} is not trusted: {e:#}")),
            }
        }

        let ntauth = !leaving && ctx.settings.policy("SmartcardNtAuth").enabled();
        st.ntauth = if ntauth { read_store(ctx, PkiStore::NtAuth, &st.ntauth, "NTAuth store") } else { Vec::new() };
        let mut ntauth_certs: BTreeMap<String, Accepted> = BTreeMap::new();
        for der in st.ntauth.iter().filter_map(|c| b64.decode(c).ok()) {
            match accept(ctx.sys, &der, None, &[]) {
                Ok(cert) => {
                    ntauth_certs.insert(cert.thumbprint().to_owned(), cert);
                }
                Err(e) => ctx.warnings.push(format!("NTAuth certificate is not trusted: {e:#}")),
            }
        }

        // The system trust store.
        let store = TrustStore::of(ctx.distro);
        let anchors: Vec<DesiredFile> = match store {
            Some(s) => roots.values().map(|r| DesiredFile::new(s.path(r.cert.thumbprint()), r.cert.pem(), 0o644)).collect(),
            None => {
                if !roots.is_empty() {
                    ctx.warnings.push(format!("the system trust store of {:?} is not supported; {} root(s) not added", ctx.distro.id, roots.len()));
                }
                Vec::new()
            }
        };
        let mut failure = None;
        match ctx.sync_files(&anchors) {
            Ok(true) => st.update_pending = store.map(|s| s.update().display()),
            Ok(false) => {}
            Err(e) => failure = Some(e),
        }
        if store.is_none() {
            st.update_pending = None;
        }
        if let (Some(s), Some(_)) = (store, &st.update_pending) {
            let cmd = s.update();
            let shown = cmd.display();
            match ctx.sys.exec(cmd) {
                Ok(out) if out.ok() => {
                    st.update_pending = None;
                    ctx.changes.push(format!("ran {shown}"));
                }
                Ok(out) => failure = failure.or(Some(anyhow::anyhow!("`{shown}` failed: {}; it runs again at the next refresh", out.error_text()))),
                Err(e) => failure = failure.or(Some(e)),
            }
        }

        // The NTAuth store, for SSSD. An NTAuth store with no certificate lgp accepts
        // still becomes the PEM, with no certificate in it: SSSD then trusts no CA for
        // smart-card logon, as Windows does. Dropping pam_cert_db_path instead would
        // make SSSD trust its default database again, widening trust as the admin
        // narrows it. (SSSD reads the file only in p11_child, which fails to load a PEM
        // without a certificate and so finds no smart card; sssd and password logon run on.)
        let sssd = ctx.sys.have("sssd");
        let mut smartcard = Vec::new();
        if ntauth && !sssd {
            ctx.warnings.push("SSSD is not installed: the NTAuth store is not written".into());
        } else if ntauth {
            let pem: String = if ntauth_certs.is_empty() {
                ctx.warnings.push(format!(
                    "the NTAuth store has no certificate to trust: {NTAUTH_PEM} holds none, so SSSD refuses smart-card logon until the store has one"
                ));
                header("#", "the NTAuth store, which has no certificate to trust: SSSD refuses smart-card logon")
            } else {
                ntauth_certs.values().map(Accepted::pem).collect()
            };
            smartcard.push(DesiredFile::new(NTAUTH_PEM, pem, 0o644));
            match admin_cert_db_path(ctx.sys) {
                Some(file) => ctx
                    .warnings
                    .push(format!("pam_cert_db_path is already set in {file}: SSSD's setting is left alone, and {NTAUTH_PEM} is written for it to point at")),
                None => {
                    let body = format!("{}[pam]\npam_cert_db_path = {NTAUTH_PEM}\n", header("#", "smart-card CAs from the NTAuth store"));
                    smartcard.push(DesiredFile::new(NTAUTH_CONF, body, 0o600));
                    if ctx.sys.read_opt(SSSD_DEFAULT_CA_DB).ok().flatten().is_some_and(|b| !b.iter().all(u8::is_ascii_whitespace)) {
                        ctx.warnings.push(format!(
                            "{SSSD_DEFAULT_CA_DB} is not empty, but SSSD no longer reads it: pam_cert_db_path points at {NTAUTH_PEM}, the NTAuth store, instead"
                        ));
                    }
                }
            }
        }
        match state::sync_files(ctx.sys, ctx.state, NTAUTH_OWNER, &smartcard, &mut ctx.changes, None) {
            Ok(true) if sssd => match ctx.sys.exec(Cmd::new("systemctl").args(["try-restart", "sssd"])) {
                Ok(out) if out.ok() => ctx.changes.push("restarted sssd".into()),
                Ok(out) => ctx.warnings.push(format!("cannot restart sssd: {}", out.error_text())),
                Err(e) => ctx.warnings.push(format!("cannot restart sssd: {e:#}")),
            },
            Ok(_) => {}
            Err(e) => failure = failure.or(Some(e)),
        }

        ctx.state.cse_set(self.id(), &st);

        // What is in the trust store now, also when this refresh failed: `lgp result`
        // never hides a trusted root.
        let problem = failure.as_ref().map(|e| format!("{e:#}").lines().next().unwrap_or_default().to_owned());
        let outcome = if problem.is_some() { ItemOutcome::Failed } else { ItemOutcome::Applied };
        let not_settled = |detail: String| match &problem {
            Some(p) => format!("{detail}; not settled: {p}"),
            None => detail,
        };
        if let Some(s) = store {
            for path in ctx.state.owned_by(&ctx.owner) {
                let item = match roots.values().find(|r| s.path(r.cert.thumbprint()) == path) {
                    Some(r) => {
                        let mut detail = format!("thumbprint {}", r.cert.thumbprint());
                        if r.from_ad {
                            detail = format!("{AD_SOURCE}, {detail}");
                        }
                        ItemResult {
                            gpo: r.gpos.join(", "),
                            kind: "Trusted root".into(),
                            name: r.cert.subject().to_owned(),
                            outcome,
                            detail: Some(not_settled(detail)),
                        }
                    }
                    None => ItemResult {
                        gpo: String::new(),
                        kind: "Trusted root".into(),
                        name: path.clone(),
                        outcome,
                        detail: Some(not_settled("no longer wanted, still in the trust store".into())),
                    },
                };
                ctx.items.push(item);
            }
        }
        if ctx.state.files.get(NTAUTH_PEM).is_some_and(|m| m.owner == NTAUTH_OWNER) {
            for c in ntauth_certs.values() {
                ctx.items.push(ItemResult {
                    gpo: String::new(),
                    kind: "NTAuth CA".into(),
                    name: c.subject().to_owned(),
                    outcome,
                    detail: Some(not_settled(format!("smart-card logon (SSSD), thumbprint {}", c.thumbprint()))),
                });
            }
        }
        if let Some(e) = failure {
            return Err(e);
        }
        if store.is_none() && !roots.is_empty() {
            return Ok(Outcome::NotApplicable(format!("no supported system trust store on {:?}", ctx.distro.id)));
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests;
