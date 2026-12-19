//! Where policy comes from. The engine talks to a [`PolicySource`]; the real
//! one is [`crate::ad::AdSource`], tests use an in-memory fixture.

use anyhow::Result;
use lgp_core::gpo::Gpo;
use lgp_core::resolve::Som;
use lgp_core::sid::Sid;
use std::collections::HashMap;
use std::fmt::Write;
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
    /// What the change watch compares: the [`fingerprint`] of the principal's
    /// SOM chain and the GPOs linked to it, read as cheaply as the source can.
    fn fingerprint(&self, principal: &Principal) -> Result<String> {
        let snap = self.snapshot(principal)?;
        Ok(fingerprint(&snap.soms, &snap.gpos))
    }
    /// Looks up a WMI filter by its `gPCWQLFilter` reference: `(name, msWMI-Parm2)`, unparsed so the engine can deny on a parse error.
    fn wmi_filter(&self, reference: &str) -> Result<Option<(String, String)>>;
    /// Makes the GPO's SYSVOL folder available locally and returns its path.
    fn fetch_gpo(&self, gpo: &Gpo) -> Result<PathBuf>;
    /// What went wrong without failing since last asked (a cached GPO copy
    /// applied because SYSVOL did not answer): the refresh lists it in its errors.
    fn take_warnings(&self) -> Vec<String> {
        Vec::new()
    }
    /// Name lookups for CSEs that need them (e.g. group name -> DN).
    fn directory(&self) -> Option<&dyn Directory>;
}

/// A hash of what decides which GPOs apply and whether they changed: each SOM
/// of the chain in order (its DN, Block Inheritance, its links in order with
/// their options), and each linked GPO the principal can read (version, flags,
/// WMI filter link). Security filtering and group membership are not in it.
/// FNV-1a, so that it stays the same across builds of lgp (a saved one is
/// compared with a new one).
pub fn fingerprint(soms: &[Som], gpos: &HashMap<String, Gpo>) -> String {
    let mut text = String::new();
    for som in soms {
        let _ = writeln!(text, "som {} {}", som.dn.to_ascii_lowercase(), som.block_inheritance);
        for l in &som.links {
            let _ = writeln!(text, "link {} {}", l.guid.to_ascii_uppercase(), l.options);
        }
    }
    let mut sorted: Vec<&Gpo> = gpos.values().collect();
    sorted.sort_by_key(|g| g.guid.to_ascii_uppercase());
    for g in sorted {
        let _ = writeln!(text, "gpo {} {} {} {}", g.guid.to_ascii_uppercase(), g.version, g.flags, g.wmi_filter.as_deref().unwrap_or(""));
    }
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
    format!("{hash:016x}")
}

/// A user's fingerprint under loopback processing, whose GPOs come from the
/// computer's chain too.
pub fn with_loopback(user: &str, machine: &str) -> String {
    format!("{user}+{machine}")
}

pub trait Directory {
    /// The domain controller this refresh reads from, when it reads from one.
    fn domain_controller(&self) -> Option<&str> {
        None
    }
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
pub mod testing {
    //! An in-memory domain for tests.
    use super::*;
    use crate::ad::sysvol::gpo_cache_dir;
    use crate::sys::Sys;

    /// An in-memory domain whose GPO folders are written straight into lgp's SYSVOL cache.
    pub struct Fixture<'a> {
        pub sys: &'a Sys,
        pub snap: Snapshot,
        /// `gPCWQLFilter` reference -> (msWMI-Name, msWMI-Parm2).
        pub wmi: HashMap<String, (String, String)>,
        pub fail: bool,
        /// Users' snapshots by sAMAccountName (`snap` for the others and the computer).
        pub users: HashMap<String, Snapshot>,
        /// What [`PolicySource::take_warnings`] answers, once.
        pub warnings: std::cell::RefCell<Vec<String>>,
    }

    impl<'a> Fixture<'a> {
        pub fn new(sys: &'a Sys, snap: Snapshot) -> Self {
            Fixture { sys, snap, wmi: HashMap::new(), fail: false, users: HashMap::new(), warnings: Default::default() }
        }
    }

    impl<'a> PolicySource for Fixture<'a> {
        fn snapshot(&self, p: &Principal) -> Result<Snapshot> {
            if self.fail {
                anyhow::bail!("domain controller unreachable");
            }
            let user = match p {
                Principal::User { name, .. } => self.users.get(Principal::sam_account_name(name)),
                Principal::Machine => None,
            };
            Ok(user.unwrap_or(&self.snap).clone())
        }
        fn wmi_filter(&self, r: &str) -> Result<Option<(String, String)>> {
            Ok(self.wmi.get(r).cloned())
        }
        fn fetch_gpo(&self, gpo: &Gpo) -> Result<PathBuf> {
            Ok(self.sys.path(gpo_cache_dir(&gpo.guid)))
        }
        fn take_warnings(&self) -> Vec<String> {
            self.warnings.take()
        }
        fn directory(&self) -> Option<&dyn Directory> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lgp_core::gplink::GpLink;
    use lgp_core::resolve::SomKind;

    #[test]
    fn sam_names() {
        assert_eq!(Principal::sam_account_name("jdoe@corp.example.com"), "jdoe");
        assert_eq!(Principal::sam_account_name("CORP\\jdoe"), "jdoe");
        assert_eq!(Principal::sam_account_name("jdoe"), "jdoe");
    }

    fn link(guid: &str, options: u32) -> GpLink {
        GpLink { gpo_dn: format!("CN={guid},CN=Policies,CN=System,DC=corp,DC=example,DC=com"), guid: guid.into(), options }
    }

    fn gpo(guid: &str, version: u32) -> (String, Gpo) {
        (guid.into(), Gpo { guid: guid.into(), display_name: "Linux Baseline".into(), version, ..Default::default() })
    }

    /// AC1/AC2: the same AD gives the same fingerprint, read in any order; each
    /// change the watch must see gives another one.
    #[test]
    fn the_fingerprint_changes_with_links_versions_and_options() {
        let soms = vec![
            Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link("{A}", 0)], block_inheritance: false },
            Som { dn: "OU=Linux,DC=corp,DC=example,DC=com".into(), kind: SomKind::Ou, links: vec![link("{B}", 0), link("{C}", 0)], block_inheritance: false },
        ];
        let gpos: HashMap<String, Gpo> = [gpo("{A}", 1), gpo("{B}", 3), gpo("{C}", 65537)].into_iter().collect();
        let base = fingerprint(&soms, &gpos);
        assert_eq!(base.len(), 16);
        // Unchanged (a HashMap iterates in any order; DNs differ only in case).
        let mut same = soms.clone();
        same[1].dn = same[1].dn.to_ascii_lowercase();
        let rebuilt: HashMap<String, Gpo> = gpos.clone().into_iter().collect::<Vec<_>>().into_iter().rev().collect();
        assert_eq!(fingerprint(&same, &rebuilt), base);
        // A display name is not policy.
        let mut renamed = gpos.clone();
        renamed.get_mut("{B}").unwrap().display_name = "Linux Servers".into();
        assert_eq!(fingerprint(&soms, &renamed), base);

        let mut changes: Vec<(&str, Vec<Som>, HashMap<String, Gpo>)> = Vec::new();
        let mut g = gpos.clone();
        g.get_mut("{B}").unwrap().version = 4;
        changes.push(("versionNumber", soms.clone(), g));
        let mut g = gpos.clone();
        g.get_mut("{C}").unwrap().flags = 1;
        changes.push(("flags", soms.clone(), g));
        let mut g = gpos.clone();
        g.get_mut("{A}").unwrap().wmi_filter = Some("[corp.example.com;{F};0]".into());
        changes.push(("WMI filter", soms.clone(), g));
        let mut s = soms.clone();
        s[1].links.push(link("{D}", 0));
        changes.push(("new link to an unreadable GPO", s, gpos.clone()));
        let mut s = soms.clone();
        s[1].links.remove(0);
        changes.push(("removed link", s, gpos.clone()));
        let mut s = soms.clone();
        s[1].links.reverse();
        changes.push(("link order", s, gpos.clone()));
        let mut s = soms.clone();
        s[1].links[0].options = 2;
        changes.push(("link enforced", s, gpos.clone()));
        let mut s = soms.clone();
        s[1].block_inheritance = true;
        changes.push(("gPOptions", s, gpos.clone()));
        let mut s = soms.clone();
        s[1].dn = "OU=Servers,DC=corp,DC=example,DC=com".into();
        changes.push(("moved to another OU", s, gpos.clone()));
        for (what, s, g) in changes {
            assert_ne!(fingerprint(&s, &g), base, "{what}");
        }
    }
}
