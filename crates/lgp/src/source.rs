//! Where policy comes from. The engine talks to a [`PolicySource`]; the real
//! one is [`crate::ad::AdSource`], tests use an in-memory fixture.

use anyhow::Result;
use lgp_core::gpo::Gpo;
use lgp_core::resolve::Som;
use lgp_core::sid::Sid;
use std::collections::HashMap;
use std::path::PathBuf;

/// Who policy is being processed for.
#[derive(Debug, Clone)]
pub enum Principal {
    Machine,
    User {
        /// Login name as PAM/SSSD reports it (`jdoe`, `jdoe@corp.example.com`, `CORP\jdoe`).
        name: String,
        /// The user's Kerberos credential cache, if SSSD gave them one.
        ccache: Option<String>,
    },
}

impl Principal {
    /// `jdoe@corp.example.com` / `CORP\jdoe` -> `jdoe`
    pub fn sam_account_name(name: &str) -> &str {
        let n = name.rsplit_once('\\').map_or(name, |(_, n)| n);
        n.split_once('@').map_or(n, |(n, _)| n)
    }
}

/// What the directory says about a principal.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub dc: String,
    pub site: Option<String>,
    pub principal_dn: String,
    /// The principal's objectSid.
    pub principal_sid: Option<Sid>,
    /// The principal's own SID, its groups, and the well-known SIDs in its token.
    pub sids: Vec<Sid>,
    /// Root-most first: site, domain, OUs top-down.
    pub soms: Vec<Som>,
    /// Every readable GPO linked to those SOMs, keyed by `{GUID}`.
    pub gpos: HashMap<String, Gpo>,
}

pub trait PolicySource {
    fn snapshot(&self, principal: &Principal) -> Result<Snapshot>;
    /// Looks up a WMI filter by its `gPCWQLFilter` reference: `(name, msWMI-Parm2)`, unparsed so the engine can deny on a parse error.
    fn wmi_filter(&self, reference: &str) -> Result<Option<(String, String)>>;
    /// Makes the GPO's SYSVOL folder available locally and returns its path.
    fn fetch_gpo(&self, gpo: &Gpo) -> Result<PathBuf>;
    /// Name lookups for CSEs that need them (e.g. group name -> DN).
    fn directory(&self) -> Option<&dyn Directory>;
}

pub trait Directory {
    /// DN of the group with this name (sAMAccountName or "name@domain"), if it exists.
    fn group_dn(&self, name: &str) -> Result<Option<String>>;
    /// sAMAccountName of the account or group with this SID (`S-1-5-21-...`), if
    /// the domain has it.
    fn sid_name(&self, sid: &str) -> Result<Option<String>>;
    /// The certificates (DER `cACertificate` values) Active Directory publishes in
    /// `store`, read with the computer's credentials. A directory that cannot read
    /// them fails, so the caller keeps what it had instead of removing it.
    fn pki_certificates(&self, store: PkiStore) -> Result<Vec<Vec<u8>>> {
        anyhow::bail!("this directory does not publish {store:?} certificates")
    }
}

/// The certificate stores under `CN=Public Key Services,CN=Services` of the
/// configuration partition that every domain member reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiStore {
    /// `CN=Certification Authorities`: the enterprise root CAs, which Windows
    /// domain members trust without any policy.
    RootCas,
    /// `CN=NTAuthCertificates`: the CAs trusted to issue smart-card logon certificates.
    NtAuth,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sam_names() {
        assert_eq!(Principal::sam_account_name("jdoe@corp.example.com"), "jdoe");
        assert_eq!(Principal::sam_account_name("CORP\\jdoe"), "jdoe");
        assert_eq!(Principal::sam_account_name("jdoe"), "jdoe");
    }
}
