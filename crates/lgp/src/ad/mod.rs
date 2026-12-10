//! Active Directory policy source: Kerberos machine credentials, DC/site
//! discovery, LDAP for the GPO graph, SMB for SYSVOL.

pub mod discover;
pub mod ldap;
pub mod ldif;
pub mod sysvol;

use crate::config::{Config, STATE_DIR};
use crate::source::{Directory, PolicySource, Principal, Snapshot};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use ldap::{Ldap, Scope as LScope};
use lgp_core::dn::{escape_filter, ou_chain};
use lgp_core::gplink::{parse_gplink, GPOPTIONS_BLOCK_INHERITANCE};
use lgp_core::gpo::{normalize_guid, wmi_filter_id, Gpo};
use lgp_core::resolve::{Som, SomKind};
use lgp_core::sid::{Sid, AUTHENTICATED_USERS, EVERYONE, THIS_ORGANIZATION};
use std::collections::HashMap;
use std::path::PathBuf;

const GPO_ATTRS: &[&str] = &[
    "cn",
    "displayName",
    "gPCFileSysPath",
    "versionNumber",
    "flags",
    "nTSecurityDescriptor",
    "gPCMachineExtensionNames",
    "gPCUserExtensionNames",
    "gPCWQLFilter",
];

/// Gets a TGT for the computer account from the host keytab into lgp's own
/// credential cache, and returns the cache name.
pub fn machine_ccache(sys: &Sys, cfg: &Config) -> Result<String> {
    sys.create_dir_all(STATE_DIR)?;
    let ccache = format!("FILE:{}", sys.path(format!("{STATE_DIR}/machine.ccache")).display());
    let out = sys.query(Cmd::new("kinit").args(["-k", "-t", &cfg.keytab, "-c", &ccache, &cfg.machine_principal()]).timeout_secs(30))?;
    if !out.ok() {
        bail!(
            "cannot authenticate as {} with {}: {}\n\
             Common causes: the domain controller is unreachable (network down or blocked), \
             the clock differs from the domain controller by more than 5 minutes, \
             the computer account was deleted or reset in AD, or DNS cannot find the KDC.",
            cfg.machine_principal(),
            cfg.keytab,
            out.error_text()
        );
    }
    Ok(ccache)
}

pub struct AdSource<'a> {
    sys: &'a Sys,
    cfg: &'a Config,
    dc: String,
    site: Option<String>,
    default_nc: String,
    config_nc: String,
    machine_ccache: String,
    force_download: bool,
}

impl<'a> AdSource<'a> {
    pub fn connect(sys: &'a Sys, cfg: &'a Config, force_download: bool) -> Result<Self> {
        let machine_ccache = machine_ccache(sys, cfg)?;
        let info = discover::adcli_info(sys, &cfg.domain, cfg.domain_controller.as_deref())?;
        let dc = cfg.domain_controller.clone().unwrap_or(info.domain_controller);
        let site = cfg.site.clone().or(info.computer_site);
        let probe = Ldap { sys, server: dc.clone(), ccache: machine_ccache.clone(), timeout_secs: cfg.network_timeout_secs };
        let root = probe.base("", &["defaultNamingContext", "configurationNamingContext"])?.context("cannot read the rootDSE")?;
        Ok(Self {
            sys,
            cfg,
            dc,
            site,
            default_nc: root.str("defaultNamingContext").context("rootDSE has no defaultNamingContext")?,
            config_nc: root.str("configurationNamingContext").context("rootDSE has no configurationNamingContext")?,
            machine_ccache,
            force_download,
        })
    }

    fn ldap(&self, ccache: Option<&str>) -> Ldap<'a> {
        Ldap { sys: self.sys, server: self.dc.clone(), ccache: ccache.unwrap_or(&self.machine_ccache).to_owned(), timeout_secs: self.cfg.network_timeout_secs }
    }

    fn read_som(&self, ldap: &Ldap, dn: &str, kind: SomKind) -> Result<Option<Som>> {
        let Some(e) = ldap.base(dn, &["gPLink", "gPOptions"])? else { return Ok(None) };
        Ok(Some(Som {
            dn: dn.to_owned(),
            kind,
            links: e.str("gPLink").map(|l| parse_gplink(&l)).unwrap_or_default(),
            block_inheritance: e.u32("gPOptions").unwrap_or(0) & GPOPTIONS_BLOCK_INHERITANCE != 0,
        }))
    }

    /// A GPO's container; `sd`: with its security descriptor (security
    /// filtering), which the change watch does not need.
    fn read_gpo(&self, ldap: &Ldap, dn: &str, sd: bool) -> Result<Option<Gpo>> {
        const FILTER: &str = "(objectClass=groupPolicyContainer)";
        let found = if sd {
            ldap.search_with_sd(dn, LScope::Base, FILTER, GPO_ATTRS)?
        } else {
            let attrs: Vec<&str> = GPO_ATTRS.iter().copied().filter(|a| *a != "nTSecurityDescriptor").collect();
            ldap.search(dn, LScope::Base, FILTER, &attrs)?
        };
        let Some(e) = found.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(Gpo {
            guid: normalize_guid(&e.str("cn").unwrap_or_default()),
            dn: e.dn.clone(),
            display_name: e.str("displayName").unwrap_or_default(),
            file_sys_path: e.str("gPCFileSysPath").unwrap_or_default(),
            version: e.u32("versionNumber").unwrap_or(0),
            flags: e.u32("flags").unwrap_or(0),
            security_descriptor: e.first("nTSecurityDescriptor").map(<[u8]>::to_vec),
            machine_extensions: e.str("gPCMachineExtensionNames").unwrap_or_default(),
            user_extensions: e.str("gPCUserExtensionNames").unwrap_or_default(),
            wmi_filter: e.str("gPCWQLFilter").filter(|s| !s.trim().is_empty()),
        }))
    }

    /// Token SIDs: own SID, all (nested) groups from `tokenGroups`, plus the
    /// well-known SIDs every authenticated token carries. If `tokenGroups`
    /// cannot be read (no permission), falls back to a transitive group search.
    fn token_sids(&self, ldap: &Ldap, dn: &str, own: &Sid, primary_group_rid: Option<u32>) -> Result<Vec<Sid>> {
        let mut sids = vec![own.clone(), Sid::well_known(EVERYONE), Sid::well_known(AUTHENTICATED_USERS), Sid::well_known(THIS_ORGANIZATION)];
        let tg = ldap.base(dn, &["tokenGroups"]).ok().flatten().map(|e| e.all("tokenGroups").to_vec()).unwrap_or_default();
        if !tg.is_empty() {
            sids.extend(tg.iter().filter_map(|b| Sid::from_bytes(b).ok().map(|(s, _)| s)));
        } else {
            log::debug!("tokenGroups unreadable for {dn}; using a transitive member search");
            let groups = ldap.search(&self.default_nc, LScope::Sub, &format!("(member:1.2.840.113556.1.4.1941:={})", escape_filter(dn)), &["objectSid"])?;
            sids.extend(groups.iter().filter_map(|g| g.first("objectSid").and_then(|b| Sid::from_bytes(b).ok()).map(|(s, _)| s)));
            if let Some(rid) = primary_group_rid {
                sids.push(own.with_rid(rid));
            }
        }
        sids.sort();
        sids.dedup();
        Ok(sids)
    }

    /// The principal's directory entry, with its SID and primary group. The
    /// outer error is a failed search, the inner one an account not found.
    fn find(&self, ldap: &Ldap, principal: &Principal) -> Result<Result<ldif::Entry>> {
        let (sam, class) = match principal {
            Principal::Machine => (self.cfg.computer_account.clone(), "computer"),
            Principal::User { name, .. } => (Principal::sam_account_name(name).to_owned(), "user"),
        };
        let filter = format!("(&(objectCategory={class})(sAMAccountName={}))", escape_filter(&sam));
        let found = ldap.search(&self.default_nc, LScope::Sub, &filter, &["objectSid", "primaryGroupID"])?;
        Ok(found.into_iter().find(|e| !e.dn.is_empty()).with_context(|| format!("{class} {sam} not found in {}", self.default_nc)))
    }

    /// The SOMs of the object `dn` is in, root-most first: site, domain, OUs top-down.
    fn chain(&self, ldap: &Ldap, dn: &str) -> Result<Vec<Som>> {
        let mut soms = Vec::new();
        if let Some(site) = &self.site {
            let site_dn = format!("CN={site},CN=Sites,{}", self.config_nc);
            soms.extend(self.read_som(ldap, &site_dn, SomKind::Site)?);
        }
        soms.extend(self.read_som(ldap, &self.default_nc, SomKind::Domain)?);
        for ou in ou_chain(dn) {
            soms.extend(self.read_som(ldap, &ou, SomKind::Ou)?);
        }
        Ok(soms)
    }

    /// Every GPO linked to `soms` that can be read, by `{GUID}`.
    fn linked_gpos(&self, ldap: &Ldap, soms: &[Som], sd: bool) -> Result<HashMap<String, Gpo>> {
        let mut gpos = HashMap::new();
        for link in soms.iter().flat_map(|s| s.links.iter()) {
            if gpos.contains_key(&link.guid) {
                continue;
            }
            if let Some(g) = self.read_gpo(ldap, &link.gpo_dn, sd)? {
                gpos.insert(link.guid.clone(), g);
            }
        }
        Ok(gpos)
    }
}

impl<'a> PolicySource for AdSource<'a> {
    fn snapshot(&self, principal: &Principal) -> Result<Snapshot> {
        let ccache = match principal {
            Principal::Machine => None,
            Principal::User { ccache, .. } => ccache.as_deref(),
        };
        // Prefer the user's own ticket (as Windows processes user policy in the
        // user's context); fall back to the machine account.
        let ldap = self.ldap(ccache);
        let entry = match self.find(&ldap, principal) {
            Ok(found) => found?,
            Err(e) if ccache.is_some() => {
                log::warn!("LDAP with the user's ticket failed ({e}); retrying with the computer account");
                return self.snapshot(&match principal {
                    Principal::User { name, .. } => Principal::User { name: name.clone(), ccache: None },
                    p => p.clone(),
                });
            }
            Err(e) => return Err(e),
        };
        let (own, _) = Sid::from_bytes(entry.first("objectSid").context("object has no objectSid")?).map_err(|e| anyhow::anyhow!("{e}"))?;
        let sids = self.token_sids(&ldap, &entry.dn, &own, entry.u32("primaryGroupID"))?;
        let soms = self.chain(&ldap, &entry.dn)?;
        let gpos = self.linked_gpos(&ldap, &soms, true)?;
        Ok(Snapshot { dc: self.dc.clone(), site: self.site.clone(), principal_dn: entry.dn, principal_sid: Some(own), sids, soms, gpos })
    }

    /// The change watch's poll: with the computer's ticket, the principal's
    /// entry, its SOMs and their GPOs, without token groups or security
    /// descriptors (what a refresh reads besides).
    fn fingerprint(&self, principal: &Principal) -> Result<String> {
        let ldap = self.ldap(None);
        let entry = self.find(&ldap, principal)??;
        let soms = self.chain(&ldap, &entry.dn)?;
        let gpos = self.linked_gpos(&ldap, &soms, false)?;
        Ok(crate::source::fingerprint(&soms, &gpos))
    }

    fn wmi_filter(&self, reference: &str) -> Result<Option<(String, String)>> {
        let Some(id) = wmi_filter_id(reference) else { return Ok(None) };
        let base = format!("CN=SOM,CN=WMIPolicy,CN=System,{}", self.default_nc);
        let found = self.ldap(None).search(
            &base,
            LScope::One,
            &format!("(&(objectClass=msWMI-Som)(msWMI-ID={}))", escape_filter(&id)),
            &["msWMI-Name", "msWMI-Parm2"],
        )?;
        Ok(found.into_iter().next().map(|e| (e.str("msWMI-Name").unwrap_or(id), e.str("msWMI-Parm2").unwrap_or_default())))
    }

    fn fetch_gpo(&self, gpo: &Gpo) -> Result<PathBuf> {
        sysvol::Sysvol {
            sys: self.sys,
            server: self.dc.clone(),
            ccache: self.machine_ccache.clone(),
            timeout_secs: self.cfg.network_timeout_secs,
            force: self.force_download,
        }
        .sync(gpo)
    }

    fn directory(&self) -> Option<&dyn Directory> {
        Some(self)
    }
}

impl<'a> Directory for AdSource<'a> {
    fn group_dn(&self, name: &str) -> Result<Option<String>> {
        let sam = Principal::sam_account_name(name);
        let filter = format!("(&(objectCategory=group)(|(sAMAccountName={0})(cn={0})))", escape_filter(sam));
        Ok(self.ldap(None).search(&self.default_nc, LScope::Sub, &filter, &["cn"])?.into_iter().map(|e| e.dn).find(|dn| !dn.is_empty()))
    }

    fn sid_name(&self, sid: &str) -> Result<Option<String>> {
        // Active Directory takes a SID in its string form in a filter; parsing it
        // first keeps anything else out of the filter.
        let sid: Sid = sid.trim().parse().map_err(|e| anyhow::anyhow!("{e}"))?;
        let filter = format!("(objectSid={sid})");
        Ok(self.ldap(None).search(&self.default_nc, LScope::Sub, &filter, &["sAMAccountName"])?.into_iter().find_map(|e| e.str("sAMAccountName")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinit_failure_names_the_common_causes() {
        let (_d, sys, fake) = crate::sys::testing::sys();
        fake.respond("kinit", 1, "kinit: Cannot contact any KDC for realm 'CORP.EXAMPLE.COM'");
        let cfg = Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "UBU01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        };
        let e = format!("{:#}", machine_ccache(&sys, &cfg).unwrap_err());
        assert!(e.contains("Cannot contact any KDC") && e.contains("unreachable") && e.contains("clock"), "{e}");
    }

    /// `lgp update --user` and the daemon's background refresh have no ticket of
    /// the user's: the user's OU and groups come from LDAP with the computer's,
    /// also when the computer may not read the user's `tokenGroups`.
    #[test]
    fn a_user_snapshot_needs_only_the_computers_ticket() {
        use base64::Engine;
        let (_d, sys, fake) = crate::sys::testing::sys();
        let cfg = Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "UBU01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        };
        let src = AdSource {
            sys: &sys,
            cfg: &cfg,
            dc: "dc1.corp.example.com".into(),
            site: None,
            default_nc: "DC=corp,DC=example,DC=com".into(),
            config_nc: "CN=Configuration,DC=corp,DC=example,DC=com".into(),
            machine_ccache: "FILE:/var/lib/lgp/machine.ccache".into(),
            force_download: false,
        };
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(Sid::well_known(s).to_bytes());
        const P: &str = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=5 -l 5 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b ";
        let user = "CN=John Doe,OU=Staff,OU=Corp,DC=corp,DC=example,DC=com";
        fake.respond(
            &format!("{P}DC=corp,DC=example,DC=com -s sub (&(objectCategory=user)(sAMAccountName=jdoe))"),
            0,
            &format!("dn: {user}\nobjectSid:: {}\nprimaryGroupID: 513\n", b64("S-1-5-21-1-2-3-1500")),
        );
        // tokenGroups not readable: the entry comes back without it.
        fake.respond(&format!("{P}{user} -s base"), 0, &format!("dn: {user}\n"));
        fake.respond(
            &format!("{P}DC=corp,DC=example,DC=com -s sub (member:1.2.840.113556.1.4.1941:="),
            0,
            &format!("dn: CN=Linux Admins,OU=Groups,DC=corp,DC=example,DC=com\nobjectSid:: {}\n", b64("S-1-5-21-1-2-3-1700")),
        );
        for som in ["DC=corp,DC=example,DC=com", "OU=Corp,DC=corp,DC=example,DC=com", "OU=Staff,OU=Corp,DC=corp,DC=example,DC=com"] {
            fake.respond(&format!("{P}{som} -s base"), 0, &format!("dn: {som}\n"));
        }
        let snap = src.snapshot(&Principal::User { name: "jdoe@corp.example.com".into(), ccache: None }).unwrap();
        assert_eq!(snap.principal_dn, user);
        let soms: Vec<&str> = snap.soms.iter().map(|s| s.dn.as_str()).collect();
        assert_eq!(soms, ["DC=corp,DC=example,DC=com", "OU=Corp,DC=corp,DC=example,DC=com", "OU=Staff,OU=Corp,DC=corp,DC=example,DC=com"]);
        for sid in ["S-1-5-21-1-2-3-1500", "S-1-5-21-1-2-3-1700", "S-1-5-21-1-2-3-513", AUTHENTICATED_USERS] {
            assert!(snap.sids.contains(&Sid::well_known(sid)), "{sid} missing from {:?}", snap.sids);
        }
        let searches = fake.cmds_of("ldapsearch");
        assert!(searches.len() >= 6, "{:?}", fake.commands());
        assert!(searches.iter().all(|c| c.env.iter().any(|(k, v)| k == "KRB5CCNAME" && v == "FILE:/var/lib/lgp/machine.ccache")));
    }

    /// The change watch's poll reads less than a refresh (no token groups, no
    /// security descriptors) and comes to the fingerprint the refresh saves.
    #[test]
    fn the_watch_poll_reads_less_and_matches_the_refresh() {
        use base64::Engine;
        let (_d, sys, fake) = crate::sys::testing::sys();
        let cfg = Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "LINUX01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        };
        let src = AdSource {
            sys: &sys,
            cfg: &cfg,
            dc: "dc1.corp.example.com".into(),
            site: None,
            default_nc: "DC=corp,DC=example,DC=com".into(),
            config_nc: "CN=Configuration,DC=corp,DC=example,DC=com".into(),
            machine_ccache: "FILE:/var/lib/lgp/machine.ccache".into(),
            force_download: false,
        };
        const P: &str = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=5 -l 5 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b ";
        let computer = "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com";
        let sid = base64::engine::general_purpose::STANDARD.encode(Sid::well_known("S-1-5-21-1-2-3-1105").to_bytes());
        fake.respond(
            &format!("{P}DC=corp,DC=example,DC=com -s sub (&(objectCategory=computer)(sAMAccountName=LINUX01$))"),
            0,
            &format!("dn: {computer}\nobjectSid:: {sid}\nprimaryGroupID: 515\n"),
        );
        fake.respond(&format!("{P}{computer} -s base"), 0, &format!("dn: {computer}\n"));
        let gpo = |guid: &str| format!("cn={{{guid}}},cn=policies,cn=system,DC=corp,DC=example,DC=com");
        for (som, guid) in [
            ("DC=corp,DC=example,DC=com", "31B2F340-016D-11D2-945F-00C04FB984F9"),
            ("OU=Linux,DC=corp,DC=example,DC=com", "B0C1A2D3-0000-4000-8000-000000000001"),
        ] {
            fake.respond(&format!("{P}{som} -s base"), 0, &format!("dn: {som}\ngPLink: [LDAP://{};0]\ngPOptions: 0\n", gpo(guid)));
            fake.respond(
                &format!("{P}{} -s base", gpo(guid)),
                0,
                &format!("dn: {}\ncn: {{{guid}}}\ndisplayName: GPO {guid}\nversionNumber: 7\nflags: 0\n", gpo(guid)),
            );
        }
        let snap = src.snapshot(&Principal::Machine).unwrap();
        assert_eq!(snap.gpos.len(), 2);
        let refreshed = crate::source::fingerprint(&snap.soms, &snap.gpos);

        fake.log.lock().unwrap().clear();
        assert_eq!(src.fingerprint(&Principal::Machine).unwrap(), refreshed);
        let reads = fake.commands();
        assert_eq!(reads.len(), 5, "the account, two SOMs, two GPOs: {reads:?}");
        assert!(
            reads.iter().all(|c| !c.contains(" -E ") && !c.contains("nTSecurityDescriptor") && !c.contains("tokenGroups") && !c.contains("member:")),
            "{reads:?}"
        );
    }
}
