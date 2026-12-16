//! Active Directory policy source: Kerberos machine credentials, DC/site
//! discovery, LDAP for the GPO graph, SMB for SYSVOL.

pub mod discover;
pub mod ldap;
pub mod ldif;
pub mod sysvol;

use crate::config::{Config, STATE_DIR};
use crate::source::{Directory, PkiStore, PolicySource, Principal, Snapshot};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use ldap::{Ldap, Scope as LScope};
use lgp_core::dn::{escape_filter, ou_chain, split_dn};
use lgp_core::gplink::{parse_gplink, GPOPTIONS_BLOCK_INHERITANCE};
use lgp_core::gpo::{normalize_guid, wmi_filter_id, Gpo};
use lgp_core::resolve::{Som, SomKind};
use lgp_core::sid::{Sid, AUTHENTICATED_USERS, EVERYONE, THIS_ORGANIZATION};
use std::cell::RefCell;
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

const SOM_ATTRS: &[&str] = &["gPLink", "gPOptions"];

fn gpo_attrs_without_sd() -> Vec<&'static str> {
    GPO_ATTRS.iter().copied().filter(|a| *a != "nTSecurityDescriptor").collect()
}

/// The most DNs the change watch asks for in one search (an OR of
/// `distinguishedName` matches); more take one search for each [`BATCH_MAX`].
const BATCH_MAX: usize = 50;

/// The RDNs of `dn` as Active Directory compares them: case and the spaces
/// around the separators ignored (an escaped trailing space is kept).
fn rdn_keys(dn: &str) -> Vec<String> {
    split_dn(dn)
        .iter()
        .map(|r| r.split_once('=').map_or_else(|| r.clone(), |(t, v)| format!("{}={}", t.trim(), v.trim_start_matches(' '))).to_ascii_lowercase())
        .collect()
}

/// `dn` as Active Directory compares it ([`rdn_keys`]). Matches what a search
/// returned with what was asked.
fn dn_key(dn: &str) -> String {
    rdn_keys(dn).join(",")
}

/// Whether `dn` is below `container`, compared RDN by RDN: an escaped comma
/// (`OU=x\,cn=policies`) is part of one RDN, not a separator.
fn is_below(dn: &str, container: &str) -> bool {
    let (dn, container) = (rdn_keys(dn), rdn_keys(container));
    dn.len() > container.len() && dn.ends_with(&container)
}

/// A filter matching any of `dns`, each escaped.
fn any_dn(dns: &[&str]) -> String {
    let terms: String = dns.iter().map(|dn| format!("(distinguishedName={})", escape_filter(dn))).collect();
    format!("(|{terms})")
}

fn som_from(dn: &str, kind: SomKind, e: &ldif::Entry) -> Som {
    Som {
        dn: dn.to_owned(),
        kind,
        links: e.str("gPLink").map(|l| parse_gplink(&l)).unwrap_or_default(),
        block_inheritance: e.u32("gPOptions").unwrap_or(0) & GPOPTIONS_BLOCK_INHERITANCE != 0,
    }
}

fn gpo_from(e: &ldif::Entry) -> Gpo {
    Gpo {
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
    }
}

/// The refreshes' credential cache.
const MACHINE_CCACHE: &str = "machine.ccache";
/// The change watch's own credential cache, so that a poll never rewrites the
/// cache a refresh is reading with (and needs no refresh lock).
pub const WATCH_CCACHE: &str = "watch.ccache";

fn ccache_name(sys: &Sys, file: &str) -> String {
    format!("FILE:{}", sys.path(format!("{STATE_DIR}/{file}")).display())
}

/// Gets a TGT for the computer account from the host keytab into lgp's own
/// credential cache, and returns the cache name.
pub fn machine_ccache(sys: &Sys, cfg: &Config) -> Result<String> {
    kinit(sys, cfg, MACHINE_CCACHE)
}

fn kinit(sys: &Sys, cfg: &Config, file: &str) -> Result<String> {
    sys.create_dir_all(STATE_DIR)?;
    let ccache = ccache_name(sys, file);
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
    // kinit makes the cache 0600; make sure of it (it holds the computer's TGT).
    let path = sys.path(format!("{STATE_DIR}/{file}"));
    if path.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).with_context(|| format!("cannot protect {}", path.display()))?;
    }
    Ok(ccache)
}

/// For the change watch only, in its own cache ([`WATCH_CCACHE`]): the
/// computer's ticket already there when it stays valid for at least `min`
/// more, so that a poll every few minutes does not ask the KDC each time;
/// otherwise a new one. klist cannot tell a ticket the domain refuses (the
/// clock stepped): that one is [`new_watch_ccache`]'s to replace. With the
/// cache, whether its ticket was reused: only a reused ticket can be one the
/// domain refuses for a clock that moved since it was got.
pub fn watch_ccache(sys: &Sys, cfg: &Config, min: std::time::Duration) -> Result<(String, bool)> {
    let ccache = ccache_name(sys, WATCH_CCACHE);
    match tgt_valid_for(sys, &ccache, &cfg.realm) {
        Some(left) if left >= min => Ok((ccache, true)),
        _ => Ok((kinit(sys, cfg, WATCH_CCACHE)?, false)),
    }
}

/// The watch's new ticket after the domain refused the one in [`WATCH_CCACHE`]:
/// the cache goes first, so that a failed kinit leaves no refused ticket to reuse.
pub fn new_watch_ccache(sys: &Sys, cfg: &Config) -> Result<String> {
    let path = sys.path(format!("{STATE_DIR}/{WATCH_CCACHE}"));
    if let Err(e) = std::fs::remove_file(&path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e).with_context(|| format!("cannot remove {}", path.display()));
        }
    }
    kinit(sys, cfg, WATCH_CCACHE)
}

/// How much longer the TGT for `realm` in `ccache` is valid; `None` when there
/// is none, it expired, or `klist` says something this cannot read (then: a new one).
fn tgt_valid_for(sys: &Sys, ccache: &str, realm: &str) -> Option<std::time::Duration> {
    // -s: exit status only, 0 for a TGT that has not expired.
    if !sys.query(Cmd::new("klist").args(["-s", "-c", ccache]).timeout_secs(10)).ok()?.ok() {
        return None;
    }
    let out = sys.query(Cmd::new("klist").args(["-c", ccache]).env("LC_ALL", "C").timeout_secs(10)).ok()?;
    if !out.ok() {
        return None;
    }
    let expires = tgt_expiry(&out.stdout, realm)?;
    (expires - chrono::Local::now()).to_std().ok()
}

/// The expiry of the TGT of `realm` in MIT `klist` output under `LC_ALL=C`:
/// the line "<start date> <time>  <expiry date> <time>  krbtgt/REALM@REALM".
fn tgt_expiry(klist: &str, realm: &str) -> Option<chrono::DateTime<chrono::Local>> {
    use chrono::TimeZone;
    let tgt = format!("krbtgt/{realm}@{realm}");
    let line = klist.lines().find(|l| l.split_whitespace().nth(4).is_some_and(|p| p.eq_ignore_ascii_case(&tgt)))?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let when = format!("{} {}", words.get(2)?, words.get(3)?);
    let naive = ["%m/%d/%y %H:%M:%S", "%m/%d/%Y %H:%M:%S"].iter().find_map(|f| chrono::NaiveDateTime::parse_from_str(&when, f).ok())?;
    chrono::Local.from_local_datetime(&naive).earliest()
}

/// Where policy is read: what [`AdSource::discover`] found. The change watch
/// keeps it between polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub dc: String,
    pub site: Option<String>,
    pub default_nc: String,
    pub config_nc: String,
    pub other_domains: DomainDcs,
}

/// A domain controller of each other domain of the forest that a GPO linked
/// here lives in (a site's GPO, a parent domain's GPO linked to an OU), by
/// the domain's DNS name in lower case: found once for a [`Connection`] and
/// shared by its clones, so the change watch's polls do not find it again.
#[derive(Debug, Clone, Default)]
pub struct DomainDcs(std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>);

impl DomainDcs {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<String, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl PartialEq for DomainDcs {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0) || *self.map() == *other.map()
    }
}

impl Eq for DomainDcs {}

/// The DNS name of the domain `dn` is in (its trailing `DC=` parts), when that
/// is not the domain whose naming context is `default_nc`.
fn other_domain(dn: &str, default_nc: &str) -> Option<String> {
    let mut labels: Vec<&str> = dn
        .split(',')
        .rev()
        .map(str::trim)
        .map_while(|part| part.get(..3).filter(|k| k.eq_ignore_ascii_case("DC=")).map(|_| &part[3..]))
        .collect();
    labels.reverse();
    let nc = labels.iter().map(|l| format!("DC={l}")).collect::<Vec<_>>().join(",");
    let own = default_nc.split(',').map(str::trim).collect::<Vec<_>>().join(",");
    (!labels.is_empty() && !nc.eq_ignore_ascii_case(&own)).then(|| labels.join(".").to_ascii_lowercase())
}

pub struct AdSource<'a> {
    sys: &'a Sys,
    cfg: &'a Config,
    dc: String,
    site: Option<String>,
    default_nc: String,
    config_nc: String,
    other_domains: DomainDcs,
    machine_ccache: String,
    force_download: bool,
    /// What this source read, by (ticket, DN): a principal and the computer
    /// (loopback, or the change watch's users) share SOMs and GPOs.
    soms: RefCell<HashMap<(String, String), Option<Som>>>,
    gpos: RefCell<HashMap<(String, String, bool), Option<Gpo>>>,
}

impl<'a> AdSource<'a> {
    pub fn connect(sys: &'a Sys, cfg: &'a Config, force_download: bool) -> Result<Self> {
        let machine_ccache = machine_ccache(sys, cfg)?;
        let conn = Self::discover(sys, cfg, &machine_ccache)?;
        Ok(Self::with_connection(sys, cfg, conn, machine_ccache, force_download))
    }

    /// A domain controller and the computer's site (`adcli info`), and the
    /// naming contexts (the rootDSE).
    pub fn discover(sys: &Sys, cfg: &Config, ccache: &str) -> Result<Connection> {
        let info = discover::adcli_info(sys, &cfg.domain, cfg.domain_controller.as_deref())?;
        let dc = cfg.domain_controller.clone().unwrap_or(info.domain_controller);
        let site = cfg.site.clone().or(info.computer_site);
        let probe = Ldap { sys, server: dc.clone(), ccache: ccache.to_owned(), timeout_secs: cfg.network_timeout_secs };
        let root = probe.base("", &["defaultNamingContext", "configurationNamingContext"])?.context("cannot read the rootDSE")?;
        Ok(Connection {
            dc,
            site,
            default_nc: root.str("defaultNamingContext").context("rootDSE has no defaultNamingContext")?,
            config_nc: root.str("configurationNamingContext").context("rootDSE has no configurationNamingContext")?,
            other_domains: DomainDcs::default(),
        })
    }

    pub fn with_connection(sys: &'a Sys, cfg: &'a Config, conn: Connection, machine_ccache: String, force_download: bool) -> Self {
        Self {
            sys,
            cfg,
            dc: conn.dc,
            site: conn.site,
            default_nc: conn.default_nc,
            config_nc: conn.config_nc,
            other_domains: conn.other_domains,
            machine_ccache,
            force_download,
            soms: RefCell::default(),
            gpos: RefCell::default(),
        }
    }

    fn ldap(&self, ccache: Option<&str>) -> Ldap<'a> {
        Ldap { sys: self.sys, server: self.dc.clone(), ccache: ccache.unwrap_or(&self.machine_ccache).to_owned(), timeout_secs: self.cfg.network_timeout_secs }
    }

    /// The domain controller to read `dn` from, in LDAP and SYSVOL: this
    /// source's, or for an object of another domain of the forest one of that
    /// domain, as Windows asks there (this source's would answer with a
    /// referral, and its SYSVOL holds only its own domain's GPOs).
    fn dc_for(&self, dn: &str) -> Result<String> {
        let Some(domain) = other_domain(dn, &self.default_nc) else { return Ok(self.dc.clone()) };
        if let Some(dc) = self.other_domains.map().get(&domain) {
            return Ok(dc.clone());
        }
        let dc = discover::adcli_info(self.sys, &domain, None)
            .with_context(|| format!("cannot find a domain controller of {domain} for its GPO {dn}"))?
            .domain_controller;
        log::debug!("GPOs of {domain}: read from {dc}");
        self.other_domains.map().insert(domain, dc.clone());
        Ok(dc)
    }

    fn read_som(&self, ldap: &Ldap, dn: &str, kind: SomKind) -> Result<Option<Som>> {
        let key = (ldap.ccache.clone(), dn.to_ascii_lowercase());
        if let Some(s) = self.soms.borrow().get(&key) {
            return Ok(s.clone());
        }
        let som = ldap.base(dn, SOM_ATTRS)?.map(|e| som_from(dn, kind, &e));
        self.soms.borrow_mut().insert(key, som.clone());
        Ok(som)
    }

    /// For the change watch: reads the domain and the OUs above `dn` that
    /// this source has not read yet in one search of the domain for each
    /// [`BATCH_MAX`], so that [`Self::chain`] finds them read. The site is in
    /// the configuration partition, which that search does not reach: `chain`
    /// reads it alone.
    fn prefetch_chain(&self, ldap: &Ldap, dn: &str) -> Result<()> {
        let mut wanted = vec![(self.default_nc.clone(), SomKind::Domain)];
        wanted.extend(ou_chain(dn).into_iter().map(|ou| (ou, SomKind::Ou)));
        let read = self.soms.borrow();
        wanted.retain(|(dn, _)| !read.contains_key(&(ldap.ccache.clone(), dn.to_ascii_lowercase())));
        drop(read);
        // One left is read alone, as before.
        if wanted.len() < 2 {
            return Ok(());
        }
        for chunk in wanted.chunks(BATCH_MAX) {
            let dns: Vec<&str> = chunk.iter().map(|(dn, _)| dn.as_str()).collect();
            // A subtree search from the domain, yet cheap: the lab's DC (Server
            // 2025, event 1644) resolves each distinguishedName term by index
            // ("Used indexes: idx_distinguishedName", "Visited entries: 3" for
            // 3 terms; docs/LAB.md row 121), so its cost does not grow with
            // the domain's size.
            let found: HashMap<String, ldif::Entry> =
                ldap.search(&self.default_nc, LScope::Sub, &any_dn(&dns), SOM_ATTRS)?.into_iter().map(|e| (dn_key(&e.dn), e)).collect();
            let mut soms = self.soms.borrow_mut();
            for (dn, kind) in chunk {
                // Not returned: no such object, as a base search would have said.
                let som = found.get(&dn_key(dn)).map(|e| som_from(dn, *kind, e));
                soms.insert((ldap.ccache.clone(), dn.to_ascii_lowercase()), som);
            }
        }
        Ok(())
    }

    /// For the change watch: reads the GPOs linked to `soms` that this source
    /// has not read yet (without security descriptors) in one search of the
    /// domain's Policies container for each [`BATCH_MAX`], so that
    /// [`Self::linked_gpos`] finds them read. A GPO elsewhere (linked from
    /// another domain) is read alone.
    fn prefetch_gpos(&self, ldap: &Ldap, soms: &[Som]) -> Result<()> {
        let policies = format!("CN=Policies,CN=System,{}", self.default_nc);
        let mut wanted: Vec<(&str, String)> = Vec::new();
        {
            let read = self.gpos.borrow();
            for link in soms.iter().flat_map(|s| s.links.iter()) {
                let key = dn_key(&link.gpo_dn);
                if is_below(&link.gpo_dn, &policies)
                    && !wanted.iter().any(|(_, k)| *k == key)
                    && !read.contains_key(&(ldap.ccache.clone(), link.gpo_dn.to_ascii_lowercase(), false))
                {
                    wanted.push((&link.gpo_dn, key));
                }
            }
        }
        if wanted.len() < 2 {
            return Ok(());
        }
        for chunk in wanted.chunks(BATCH_MAX) {
            let dns: Vec<&str> = chunk.iter().map(|(dn, _)| *dn).collect();
            let filter = format!("(&(objectClass=groupPolicyContainer){})", any_dn(&dns));
            let found: HashMap<String, ldif::Entry> =
                ldap.search(&policies, LScope::Sub, &filter, &gpo_attrs_without_sd())?.into_iter().map(|e| (dn_key(&e.dn), e)).collect();
            let mut gpos = self.gpos.borrow_mut();
            for (dn, key) in chunk {
                gpos.insert((ldap.ccache.clone(), dn.to_ascii_lowercase(), false), found.get(key).map(gpo_from));
            }
        }
        Ok(())
    }

    /// A GPO's container; `sd`: with its security descriptor (security
    /// filtering), which the change watch does not need.
    fn read_gpo(&self, ldap: &Ldap, dn: &str, sd: bool) -> Result<Option<Gpo>> {
        let key = (ldap.ccache.clone(), dn.to_ascii_lowercase(), sd);
        if let Some(g) = self.gpos.borrow().get(&key) {
            return Ok(g.clone());
        }
        let gpo = self.read_gpo_from(ldap, dn, sd)?;
        self.gpos.borrow_mut().insert(key, gpo.clone());
        Ok(gpo)
    }

    fn read_gpo_from(&self, ldap: &Ldap, dn: &str, sd: bool) -> Result<Option<Gpo>> {
        const FILTER: &str = "(objectClass=groupPolicyContainer)";
        let dc = self.dc_for(dn)?;
        let there;
        let ldap = if dc == ldap.server {
            ldap
        } else {
            there = Ldap { sys: self.sys, server: dc, ccache: ldap.ccache.clone(), timeout_secs: ldap.timeout_secs };
            &there
        };
        let found =
            if sd { ldap.search_with_sd(dn, LScope::Base, FILTER, GPO_ATTRS)? } else { ldap.search(dn, LScope::Base, FILTER, &gpo_attrs_without_sd())? };
        Ok(found.first().map(gpo_from))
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
    /// descriptors (what a refresh reads besides). Each search is an
    /// `ldapsearch`, a connection and a bind: the entry, the domain and its
    /// OUs, the site, the GPOs. So 4 searches for the computer when the domain
    /// and its OUs are at most [`BATCH_MAX`] (49 OUs) and its GPOs at most
    /// [`BATCH_MAX`] (3 without a site); one more for each further
    /// [`BATCH_MAX`], and one for each GPO linked from another domain. Fewer
    /// for what this source read already: a user after the computer, in the
    /// same poll, adds 3 (its entry, its OUs, its GPOs).
    fn fingerprint(&self, principal: &Principal) -> Result<String> {
        let ldap = self.ldap(None);
        let entry = self.find(&ldap, principal)??;
        self.prefetch_chain(&ldap, &entry.dn)?;
        let soms = self.chain(&ldap, &entry.dn)?;
        self.prefetch_gpos(&ldap, &soms)?;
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
            server: self.dc_for(&gpo.dn)?,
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

    fn pki_certificates(&self, store: PkiStore) -> Result<Vec<Vec<u8>>> {
        let services = format!("CN=Public Key Services,CN=Services,{}", self.config_nc);
        let (base, scope, filter) = match store {
            PkiStore::RootCas => (format!("CN=Certification Authorities,{services}"), LScope::One, "(objectClass=certificationAuthority)"),
            PkiStore::NtAuth => (format!("CN=NTAuthCertificates,{services}"), LScope::Base, "(objectClass=*)"),
        };
        let found = self.ldap(None).search(&base, scope, filter, &["cACertificate"])?;
        Ok(found.iter().flat_map(|e| e.all("cACertificate").iter().cloned()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection() -> Connection {
        Connection {
            dc: "dc1.corp.example.com".into(),
            site: None,
            default_nc: "DC=corp,DC=example,DC=com".into(),
            config_nc: "CN=Configuration,DC=corp,DC=example,DC=com".into(),
            other_domains: DomainDcs::default(),
        }
    }

    fn config() -> Config {
        Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "LINUX01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        }
    }

    /// The change watch keeps a TGT that is valid for 10 more minutes; one
    /// about to expire, an expired one, or `klist` output it cannot read
    /// gets a new one.
    #[test]
    fn the_watch_reuses_a_ticket_that_is_still_valid() {
        let ten = std::time::Duration::from_secs(600);
        let klist_for = |principal: &str, expires: chrono::DateTime<chrono::Local>, fmt: &str| {
            format!(
                "Ticket cache: FILE:/var/lib/lgp/watch.ccache\nDefault principal: LINUX01$@CORP.EXAMPLE.COM\n\nValid starting     Expires            Service principal\n{}  {}  {principal}\n\trenew until {}\n",
                (expires - chrono::Duration::hours(10)).format(fmt),
                expires.format(fmt),
                expires.format(fmt)
            )
        };
        let klist = |expires, fmt: &str| klist_for("krbtgt/CORP.EXAMPLE.COM@CORP.EXAMPLE.COM", expires, fmt);
        let now = chrono::Local::now();
        let nine = now + chrono::Duration::hours(9);
        let cases = [
            ("9 hours left", 0, klist(nine, "%m/%d/%y %H:%M:%S"), false),
            ("9 hours left, 4-digit year", 0, klist(nine, "%m/%d/%Y %H:%M:%S"), false),
            ("5 minutes left", 0, klist(now + chrono::Duration::minutes(5), "%m/%d/%y %H:%M:%S"), true),
            ("expired (klist -s fails)", 1, klist(nine, "%m/%d/%y %H:%M:%S"), true),
            ("unreadable", 0, "Ticket cache: FILE:x\nkrbtgt/CORP.EXAMPLE.COM@CORP.EXAMPLE.COM\n".to_owned(), true),
            ("another realm's TGT", 0, klist_for("krbtgt/OTHER.EXAMPLE.COM@OTHER.EXAMPLE.COM", nine, "%m/%d/%y %H:%M:%S"), true),
            ("a cross-realm TGT", 0, klist_for("krbtgt/OTHER.EXAMPLE.COM@CORP.EXAMPLE.COM", nine, "%m/%d/%y %H:%M:%S"), true),
            ("a service ticket only", 0, klist_for("ldap/dc1.corp.example.com@CORP.EXAMPLE.COM", nine, "%m/%d/%y %H:%M:%S"), true),
        ];
        for (what, s_code, listing, kinit) in cases {
            let (_d, sys, fake) = crate::sys::testing::sys();
            fake.respond("klist -s", s_code, "");
            fake.respond("klist -c", 0, &listing);
            let (ccache, reused) = watch_ccache(&sys, &config(), ten).unwrap();
            // Its own cache, never the one refreshes use.
            assert!(ccache.ends_with("/var/lib/lgp/watch.ccache"), "{what}: {ccache}");
            assert_eq!(fake.ran("kinit"), kinit, "{what}: {:?}", fake.commands());
            assert_eq!(reused, !kinit, "{what}");
            assert!(fake.commands().iter().all(|c| !c.contains("machine.ccache")), "{what}: {:?}", fake.commands());
            assert!(fake.cmds_of("klist -c").iter().all(|c| c.env.iter().any(|(k, v)| k == "LC_ALL" && v == "C")), "{what}");
        }
    }

    /// The watch's cache holds the computer's TGT: only root may read it.
    #[test]
    fn the_watch_cache_is_for_root_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, sys, fake) = crate::sys::testing::sys();
        fake.respond("klist -s", 1, "");
        let file = sys.path("/var/lib/lgp/watch.ccache");
        let made = file.clone();
        fake.on_run("kinit", move || {
            std::fs::write(&made, b"tgt").unwrap();
            std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o644)).unwrap();
        });
        watch_ccache(&sys, &config(), std::time::Duration::from_secs(600)).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }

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
        let src = AdSource::with_connection(&sys, &cfg, connection(), "FILE:/var/lib/lgp/machine.ccache".into(), false);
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
        let (_d, sys, fake, entries) = by_dn();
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
        let src = AdSource::with_connection(&sys, &cfg, connection(), "FILE:/var/lib/lgp/machine.ccache".into(), false);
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
            let som_entry = format!("dn: {som}\ngPLink: [LDAP://{};0]\ngPOptions: 0\n", gpo(guid));
            let gpo_entry = format!("dn: {}\ncn: {{{guid}}}\ndisplayName: GPO {guid}\nversionNumber: 7\nflags: 0\n", gpo(guid));
            fake.respond(&format!("{P}{som} -s base"), 0, &som_entry);
            fake.respond(&format!("{P}{} -s base", gpo(guid)), 0, &gpo_entry);
            // The watch's searches of several at once find them by DN.
            entries.lock().unwrap().extend([som_entry, gpo_entry]);
        }
        let snap = src.snapshot(&Principal::Machine).unwrap();
        assert_eq!(snap.gpos.len(), 2);
        let refreshed = crate::source::fingerprint(&snap.soms, &snap.gpos);

        // A new source, as each poll of the watch has.
        let src = AdSource::with_connection(&sys, &cfg, connection(), "FILE:/var/lib/lgp/machine.ccache".into(), false);
        fake.log.lock().unwrap().clear();
        assert_eq!(src.fingerprint(&Principal::Machine).unwrap(), refreshed);
        let reads = fake.commands();
        assert_eq!(reads.len(), 3, "the account, the two SOMs in one search, the two GPOs in one: {reads:?}");
        assert!(
            reads.iter().all(|c| !c.contains(" -E ") && !c.contains("nTSecurityDescriptor") && !c.contains("tokenGroups") && !c.contains("member:")),
            "{reads:?}"
        );

        // A user in the same OU, in the same poll: only the account is read.
        fake.respond(
            &format!("{P}DC=corp,DC=example,DC=com -s sub (&(objectCategory=user)(sAMAccountName=jdoe))"),
            0,
            &format!("dn: CN=John Doe,OU=Linux,DC=corp,DC=example,DC=com\nobjectSid:: {sid}\n"),
        );
        fake.log.lock().unwrap().clear();
        assert_eq!(src.fingerprint(&Principal::User { name: "jdoe".into(), ccache: None }).unwrap(), refreshed);
        assert_eq!(fake.commands().len(), 1, "{:?}", fake.commands());
    }

    const LDAP_SEARCH: &str = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=5 -l 5 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b ";
    const MACHINE_CCACHE_FILE: &str = "FILE:/var/lib/lgp/machine.ccache";
    const DOMAIN: &str = "DC=corp,DC=example,DC=com";
    const COMPUTER: &str = "CN=LINUX01,OU=Linux (prod),OU=Corp,DC=corp,DC=example,DC=com";
    const USER: &str = "CN=John Doe,OU=Staff,OU=People,DC=corp,DC=example,DC=com";
    const DEFAULT_DOMAIN_POLICY: &str = "31B2F340-016D-11D2-945F-00C04FB984F9";
    const CORP: &str = "C0000000-0000-4000-8000-00000000000C";
    const LINUX: &str = "A0000000-0000-4000-8000-00000000000A";
    const SITE: &str = "50000000-0000-4000-8000-000000000005";
    const PEOPLE: &str = "B0000000-0000-4000-8000-00000000000B";
    const STAFF: &str = "F0000000-0000-4000-8000-00000000000F";
    const DELETED: &str = "DE1E7ED0-0000-4000-8000-000000000000";
    const OTHER_DOMAIN_GPO: &str = "cn={E0000000-0000-4000-8000-00000000000E},cn=policies,cn=system,DC=other,DC=example,DC=com";
    const OTHER_DC: &str = "dc7.other.example.com";
    const OTHER_LDAP_SEARCH: &str = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=5 -l 5 -Q -N -Y GSSAPI -H ldap://dc7.other.example.com -b ";

    fn with_site() -> Connection {
        Connection { site: Some("HQ".into()), ..connection() }
    }

    fn jdoe() -> Principal {
        Principal::User { name: "jdoe".into(), ccache: None }
    }

    /// Directory entries (LDIF) that a search of several objects finds.
    type Entries = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

    /// Answers a search of several objects (an OR of `(distinguishedName=…)`
    /// terms) with only the entries its filter names, as a directory does, so
    /// that a term left out of the filter is an object not found. Every
    /// command goes to the fake too, which logs it and answers the others.
    ///
    /// Only the two searches the change watch makes find anything: the
    /// SOMs, a subtree search of the domain ([`DOMAIN`]), and the GPOs, a
    /// subtree search of its Policies container for groupPolicyContainer
    /// objects. Any other base, scope or filter finds nothing, as Active
    /// Directory answers a search of the wrong container (or code 32, which
    /// `Ldap::search` reads as empty too).
    struct ByDn {
        fake: crate::sys::testing::FakeRunner,
        entries: Entries,
    }

    impl crate::sys::Runner for ByDn {
        fn run(&self, cmd: &Cmd) -> std::io::Result<crate::sys::CmdOut> {
            let out = self.fake.run(cmd)?;
            let line = cmd.display();
            if !line.contains("(distinguishedName=") {
                return Ok(out);
            }
            let after = |flag: &str| cmd.args.iter().position(|a| a == flag).and_then(|i| cmd.args.get(i + 1)).map_or("", String::as_str);
            let filter = cmd.args.iter().find(|a| a.contains("(distinguishedName=")).map_or("", String::as_str);
            let pinned = after("-s") == "sub"
                && if filter.starts_with("(&(objectClass=groupPolicyContainer)(|") {
                    dn_key(after("-b")) == dn_key(&format!("CN=Policies,CN=System,{DOMAIN}"))
                } else {
                    filter.starts_with("(|") && dn_key(after("-b")) == dn_key(DOMAIN)
                };
            if !pinned {
                return Ok(crate::sys::CmdOut::default());
            }
            // A value has no `)`: the filter escapes it as `\29`.
            let asked: Vec<String> =
                line.split("(distinguishedName=").skip(1).map(|t| dn_key(&unescape_filter(t.split(')').next().unwrap_or_default()))).collect();
            let entry_dn = |e: &str| e.lines().next().and_then(|l| l.strip_prefix("dn: ")).map(dn_key).unwrap_or_default();
            let stdout = self.entries.lock().unwrap().iter().filter(|e| asked.contains(&entry_dn(e))).map(|e| format!("{}\n\n", e.trim_end())).collect();
            Ok(crate::sys::CmdOut { code: 0, stdout, stderr: String::new() })
        }
    }

    /// The `\XX` escapes of a filter value undone.
    fn unescape_filter(value: &str) -> String {
        let mut out = String::new();
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let hex: String = chars.by_ref().take(2).collect();
                out.push(char::from(u8::from_str_radix(&hex, 16).unwrap()));
            } else {
                out.push(c);
            }
        }
        out
    }

    /// A `Sys` whose fake answers searches of several objects by DN, from
    /// the entries given.
    fn by_dn() -> (tempfile::TempDir, Sys, crate::sys::testing::FakeRunner, Entries) {
        let dir = tempfile::tempdir().unwrap();
        let fake = crate::sys::testing::FakeRunner::default();
        let entries = Entries::default();
        let sys = Sys::new(dir.path().to_path_buf(), false, Box::new(ByDn { fake: fake.clone(), entries: entries.clone() }));
        (dir, sys, fake, entries)
    }

    /// A directory the fake answers both ways: one search per object, as a
    /// refresh reads, and several objects at once, as the change watch reads.
    /// The site HQ, the domain, OU=Corp (Block Inheritance) with OU=Linux
    /// (prod) and the computer in it, OU=Staff,OU=People with jdoe. Links name
    /// GPOs in lower case or as Active Directory has them, one a deleted GPO,
    /// and with `other_domain` one a GPO of another domain.
    fn directory(fake: &crate::sys::testing::FakeRunner, entries: &Entries, other_domain: bool) {
        use base64::Engine;
        let sid = |rid: &str| base64::engine::general_purpose::STANDARD.encode(Sid::well_known(&format!("S-1-5-21-1-2-3-{rid}")).to_bytes());
        let gpo_dn = |guid: &str| format!("CN={{{guid}}},CN=Policies,CN=System,{DOMAIN}");
        let link = |guid: &str, options: u32| format!("[LDAP://cn={{{guid}}},cn=policies,cn=system,{DOMAIN};{options}]");
        let site = format!("CN=HQ,CN=Sites,CN=Configuration,{DOMAIN}");
        fake.respond(&format!("{LDAP_SEARCH}{site} -s base"), 0, &format!("dn: {site}\ngPLink: {}\n", link(SITE, 0)));
        let other = if other_domain { format!("[LDAP://{OTHER_DOMAIN_GPO};0]") } else { String::new() };
        let soms = [
            (DOMAIN.to_owned(), link(DEFAULT_DOMAIN_POLICY, 0), 0),
            (format!("OU=Corp,{DOMAIN}"), format!("{}{}", link(CORP, 2), link(DELETED, 0)), 1),
            (format!("OU=Linux (prod),OU=Corp,{DOMAIN}"), format!("{}[LDAP://{};0]{other}", link(LINUX, 0), gpo_dn(DEFAULT_DOMAIN_POLICY)), 0),
            (format!("OU=People,{DOMAIN}"), link(PEOPLE, 0), 0),
            (format!("OU=Staff,OU=People,{DOMAIN}"), format!("{}{}", link(STAFF, 0), link(LINUX, 1)), 0),
        ];
        let mut entries = entries.lock().unwrap();
        for (dn, gplink, options) in soms {
            let entry = format!("dn: {dn}\ngPLink: {gplink}\ngPOptions: {options}\n\n");
            fake.respond(&format!("{LDAP_SEARCH}{dn} -s base"), 0, &entry);
            entries.push(entry);
        }
        for (guid, version, flags, wmi) in [
            (DEFAULT_DOMAIN_POLICY, 3, 0, ""),
            (CORP, 12, 0, ""),
            (LINUX, 65537, 1, "[corp.example.com;{D0000000-0000-4000-8000-00000000000D};0]"),
            (SITE, 2, 0, ""),
            (PEOPLE, 4, 0, ""),
            (STAFF, 9, 2, ""),
        ] {
            let dn = gpo_dn(guid);
            let mut entry = format!("dn: {dn}\ncn: {{{guid}}}\ndisplayName: GPO {guid}\nversionNumber: {version}\nflags: {flags}\n");
            if !wmi.is_empty() {
                entry.push_str(&format!("gPCWQLFilter: {wmi}\n"));
            }
            entry.push('\n');
            // A refresh asks with the DN the link names.
            fake.respond(&format!("{LDAP_SEARCH}cn={{{guid}}},cn=policies,cn=system,{DOMAIN} -s base"), 0, &entry);
            fake.respond(&format!("{LDAP_SEARCH}{dn} -s base"), 0, &entry);
            entries.push(entry);
        }
        fake.respond(&format!("{LDAP_SEARCH}cn={{{DELETED}}},cn=policies,cn=system,{DOMAIN} -s base"), 32, "");
        // Its own domain's controller refers elsewhere; a controller of that domain answers.
        fake.respond(&format!("{LDAP_SEARCH}{OTHER_DOMAIN_GPO} -s base"), 10, "");
        fake.respond("adcli info other.example.com", 0, &format!("domain-controller = {OTHER_DC}\n"));
        fake.respond(
            &format!("{OTHER_LDAP_SEARCH}{OTHER_DOMAIN_GPO} -s base"),
            0,
            &format!("dn: {OTHER_DOMAIN_GPO}\ncn: {{E0000000-0000-4000-8000-00000000000E}}\nversionNumber: 5\nflags: 0\n"),
        );
        fake.respond(
            &format!("{LDAP_SEARCH}{DOMAIN} -s sub (&(objectCategory=computer)(sAMAccountName=LINUX01$))"),
            0,
            &format!("dn: {COMPUTER}\nobjectSid:: {}\nprimaryGroupID: 515\n", sid("1105")),
        );
        fake.respond(
            &format!("{LDAP_SEARCH}{DOMAIN} -s sub (&(objectCategory=user)(sAMAccountName=jdoe))"),
            0,
            &format!("dn: {USER}\nobjectSid:: {}\nprimaryGroupID: 513\n", sid("1500")),
        );
        for dn in [COMPUTER, USER] {
            fake.respond(&format!("{LDAP_SEARCH}{dn} -s base"), 0, &format!("dn: {dn}\n"));
        }
    }

    /// The change watch reads several objects in one search and comes to the
    /// fingerprint a refresh (one search per object) saves for the same
    /// directory, for the computer and for a user: with a site, Block
    /// Inheritance, a GPO linked twice and named in another case, a deleted
    /// GPO, a GPO of another domain, and an OU whose name a filter escapes.
    #[test]
    fn the_watch_reads_several_at_once_and_matches_the_refresh() {
        let (_d, sys, fake, entries) = by_dn();
        let cfg = config();
        directory(&fake, &entries, true);
        let refresh = AdSource::with_connection(&sys, &cfg, with_site(), MACHINE_CCACHE_FILE.into(), false);
        let machine = refresh.snapshot(&Principal::Machine).unwrap();
        let user = refresh.snapshot(&jdoe()).unwrap();
        assert!(fake.commands().iter().all(|c| !c.contains("distinguishedName=")), "a refresh reads one by one");
        let dns = |s: &Snapshot| s.soms.iter().map(|s| s.dn.clone()).collect::<Vec<_>>();
        assert_eq!(dns(&machine).len(), 4, "site, domain, two OUs: {:?}", dns(&machine));
        assert_eq!(machine.gpos.len(), 5, "not the deleted one: {:?}", machine.gpos.keys());
        assert_eq!((dns(&user).len(), user.gpos.len()), (4, 5), "{:?} {:?}", dns(&user), user.gpos.keys());
        let machine_fp = crate::source::fingerprint(&machine.soms, &machine.gpos);
        let user_fp = crate::source::fingerprint(&user.soms, &user.gpos);
        assert_ne!(machine_fp, user_fp);

        // A new source, as each poll of the watch has: the computer, then the user.
        let poll = AdSource::with_connection(&sys, &cfg, with_site(), MACHINE_CCACHE_FILE.into(), false);
        fake.log.lock().unwrap().clear();
        assert_eq!(poll.fingerprint(&Principal::Machine).unwrap(), machine_fp);
        assert_eq!(poll.fingerprint(&jdoe()).unwrap(), user_fp);
        let batches: Vec<String> = fake.commands().into_iter().filter(|c| c.contains("(distinguishedName=")).collect();
        assert_eq!(batches.len(), 4, "SOMs and GPOs, for each: {batches:?}");
        assert!(batches.iter().any(|c| c.contains(&format!("(distinguishedName=OU=Linux \\28prod\\29,OU=Corp,{DOMAIN})"))), "{batches:?}");
        assert!(batches.iter().all(|c| !c.contains("(prod)")), "{batches:?}");
        assert!(fake.ran(&format!("{OTHER_LDAP_SEARCH}{OTHER_DOMAIN_GPO} -s base")), "another domain's GPO is read alone, there");
        // The user alone, in a poll of its own.
        let alone = AdSource::with_connection(&sys, &cfg, with_site(), MACHINE_CCACHE_FILE.into(), false);
        assert_eq!(alone.fingerprint(&jdoe()).unwrap(), user_fp);
    }

    /// A GPO of another domain of the forest (linked from a parent domain, or
    /// to a site) is read from a domain controller of that domain, and its
    /// SYSVOL folder downloaded from there: the own domain's controller only
    /// refers to it (LDAP result 10), and its SYSVOL holds only its own
    /// domain's GPOs (docs/LAB.md, "Several domain controllers", row M4). That
    /// controller is found once for a connection, so each poll of the change
    /// watch adds only the search there.
    #[test]
    fn a_gpo_of_another_domain_is_read_and_downloaded_there() {
        assert_eq!(other_domain(OTHER_DOMAIN_GPO, DOMAIN).as_deref(), Some("other.example.com"));
        assert_eq!(other_domain(&format!("CN={{{LINUX}}},CN=Policies,CN=System,{DOMAIN}"), DOMAIN), None);
        assert_eq!(other_domain("cn={X},cn=policies,cn=system,dc=Corp, dc=example,dc=com", DOMAIN), None, "case and spaces");
        assert_eq!(other_domain("CN={X},CN=Policies,CN=System,DC=example,DC=com", DOMAIN).as_deref(), Some("example.com"), "the parent");
        assert_eq!(other_domain("CN=x", DOMAIN), None);

        let (_d, sys, fake, entries) = by_dn();
        let cfg = config();
        directory(&fake, &entries, true);
        let conn = with_site();
        let refresh = AdSource::with_connection(&sys, &cfg, conn.clone(), MACHINE_CCACHE_FILE.into(), false);
        let machine = refresh.snapshot(&Principal::Machine).unwrap();
        refresh.snapshot(&jdoe()).unwrap();
        let other = machine.gpos.values().find(|g| g.dn == OTHER_DOMAIN_GPO).expect("the other domain's GPO is applied");
        assert_eq!(other.version, 5);
        assert!(!fake.ran(&format!("{LDAP_SEARCH}{OTHER_DOMAIN_GPO}")), "not asked of the own domain's controller: {:?}", fake.commands());
        assert_eq!(fake.cmds_of("adcli info").len(), 1, "found once: {:?}", fake.commands());

        // SYSVOL: the other domain's GPO from its controller, the own domain's from this one.
        let own = machine.gpos.values().find(|g| g.dn.ends_with(DOMAIN) && g.dn.contains(LINUX)).unwrap().clone();
        for (gpo, server) in [(other.clone(), OTHER_DC), (own, "dc1.corp.example.com")] {
            let gpo = Gpo { file_sys_path: format!(r"\\x\SysVol\x\Policies\{}", gpo.guid), ..gpo };
            refresh.fetch_gpo(&gpo).unwrap();
            assert!(fake.ran(&format!("smbclient //{server}/SysVol")), "{} from {server}: {:?}", gpo.dn, fake.commands());
        }

        // The change watch: polls with the same connection read there without finding it again.
        for _ in 0..2 {
            let poll = AdSource::with_connection(&sys, &cfg, conn.clone(), MACHINE_CCACHE_FILE.into(), false);
            poll.fingerprint(&Principal::Machine).unwrap();
        }
        assert_eq!(fake.cmds_of("adcli info").len(), 1, "{:?}", fake.commands());
        assert_eq!(fake.cmds_of(&format!("{OTHER_LDAP_SEARCH}{OTHER_DOMAIN_GPO}")).len(), 3, "one search there for each read");
        // A connection found anew finds it again.
        let found_again = AdSource::with_connection(&sys, &cfg, with_site(), MACHINE_CCACHE_FILE.into(), false);
        found_again.fingerprint(&Principal::Machine).unwrap();
        assert_eq!(fake.cmds_of("adcli info").len(), 2);
    }

    /// One poll of the change watch makes at most four searches (each an
    /// `ldapsearch`: a connection and a bind) for the computer: its account,
    /// the domain and its OUs, the site, the GPOs; three without a site. A
    /// logged-on user adds at most three (the site is read once). One search
    /// per object, this computer took ten and the user five.
    #[test]
    fn a_watch_poll_makes_few_searches_per_principal() {
        for (conn, computer) in [(with_site(), 4), (connection(), 3)] {
            let (_d, sys, fake, entries) = by_dn();
            let cfg = config();
            directory(&fake, &entries, false);
            let searches = || fake.commands().iter().filter(|c| c.starts_with("ldapsearch")).count();
            let src = AdSource::with_connection(&sys, &cfg, conn.clone(), MACHINE_CCACHE_FILE.into(), false);
            let polled = crate::daemon::poll(&sys, &src, &std::collections::BTreeMap::new()).unwrap();
            assert!(polled.machine.is_some());
            assert_eq!(searches(), computer, "the computer alone: {:?}", fake.commands());
            fake.log.lock().unwrap().clear();
            let src = AdSource::with_connection(&sys, &cfg, conn, MACHINE_CCACHE_FILE.into(), false);
            let polled = crate::daemon::poll(&sys, &src, &std::collections::BTreeMap::from([(1500, "jdoe".to_owned())])).unwrap();
            assert_eq!(polled.users.len(), 1);
            assert_eq!(searches(), computer + 3, "the computer and jdoe: {:?}", fake.commands());
        }
    }

    /// The `(distinguishedName=` terms of each search, in order.
    fn terms(fake: &crate::sys::testing::FakeRunner) -> Vec<usize> {
        fake.commands().iter().map(|c| c.matches("(distinguishedName=").count()).collect()
    }

    fn gpo_guid(i: usize) -> String {
        format!("{i:08X}-0000-4000-8000-000000000000")
    }

    /// The domain and its OUs, [`BATCH_MAX`] in each search: 50 in one, 51 in
    /// two, 120 in three, rather than one search per object or one very long
    /// filter.
    #[test]
    fn a_long_chain_takes_a_search_for_each_fifty() {
        for (wanted, expected) in [(BATCH_MAX, vec![0, 50]), (BATCH_MAX + 1, vec![0, 50, 1]), (120, vec![0, 50, 50, 20])] {
            let (_d, sys, fake, entries) = by_dn();
            let cfg = config();
            // The domain and wanted - 1 OUs.
            let chain: String = (0..wanted - 1).map(|i| format!("OU=L{i},")).collect();
            fake.respond(&format!("{LDAP_SEARCH}{DOMAIN} -s sub (&(objectCategory=computer)"), 0, &format!("dn: CN=LINUX01,{chain}{DOMAIN}\n"));
            entries
                .lock()
                .unwrap()
                .extend(ou_chain(&format!("CN=LINUX01,{chain}{DOMAIN}")).into_iter().chain([DOMAIN.to_owned()]).map(|dn| format!("dn: {dn}\n")));
            let src = AdSource::with_connection(&sys, &cfg, connection(), MACHINE_CCACHE_FILE.into(), false);
            src.fingerprint(&Principal::Machine).unwrap();
            assert_eq!(terms(&fake), expected, "the account, then {wanted} objects");
            assert_eq!(src.soms.borrow().values().filter(|s| s.is_some()).count(), wanted, "each one asked for and found");
        }
    }

    /// The GPOs, [`BATCH_MAX`] in each search: 50 in one, 51 in two, 120 in
    /// three.
    #[test]
    fn many_gpos_take_a_search_for_each_fifty() {
        for (linked, expected) in [(BATCH_MAX, vec![0, 0, 50]), (BATCH_MAX + 1, vec![0, 0, 50, 1]), (120, vec![0, 0, 50, 50, 20])] {
            let (_d, sys, fake, entries) = by_dn();
            let cfg = config();
            fake.respond(&format!("{LDAP_SEARCH}{DOMAIN} -s sub (&(objectCategory=computer)"), 0, &format!("dn: CN=LINUX01,CN=Computers,{DOMAIN}\n"));
            let links: String = (0..linked).map(|i| format!("[LDAP://cn={{{}}},cn=policies,cn=system,{DOMAIN};0]", gpo_guid(i))).collect();
            fake.respond(&format!("{LDAP_SEARCH}{DOMAIN} -s base"), 0, &format!("dn: {DOMAIN}\ngPLink: {links}\n"));
            entries
                .lock()
                .unwrap()
                .extend((0..linked).map(|i| format!("dn: CN={{{0}}},CN=Policies,CN=System,{DOMAIN}\ncn: {{{0}}}\nversionNumber: 1\nflags: 0\n", gpo_guid(i))));
            let src = AdSource::with_connection(&sys, &cfg, connection(), MACHINE_CCACHE_FILE.into(), false);
            src.fingerprint(&Principal::Machine).unwrap();
            assert_eq!(terms(&fake), expected, "the account, the domain alone, then {linked} GPOs");
            assert_eq!(src.gpos.borrow().values().filter(|g| g.is_some()).count(), linked, "each one asked for and found");
        }
    }

    /// Only a GPO in the domain's Policies container is read with the others;
    /// an RDN whose escaped comma makes its name end like that container is
    /// not in it, and is read alone like a GPO of another domain.
    #[test]
    fn a_gpo_only_named_like_the_policies_container_is_read_alone() {
        let policies = format!("CN=Policies,CN=System,{DOMAIN}");
        let odd = format!("cn={{{}}},OU=x\\,cn=policies,cn=system,{DOMAIN}", gpo_guid(9));
        assert!(is_below(&format!("cn={{{}}},cn=policies, cn=System,dc=corp,DC=example,DC=com", gpo_guid(1)), &policies));
        assert!(!is_below(&odd, &policies));
        assert!(!is_below(&policies, &policies));
        assert!(!is_below(OTHER_DOMAIN_GPO, &policies));

        let (_d, sys, fake, _entries) = by_dn();
        let cfg = config();
        fake.respond(&format!("{LDAP_SEARCH}{DOMAIN} -s sub (&(objectCategory=computer)"), 0, &format!("dn: CN=LINUX01,CN=Computers,{DOMAIN}\n"));
        let links: String = [gpo_guid(1), gpo_guid(2)].iter().map(|g| format!("[LDAP://cn={{{g}}},cn=policies,cn=system,{DOMAIN};0]")).collect();
        fake.respond(&format!("{LDAP_SEARCH}{DOMAIN} -s base"), 0, &format!("dn: {DOMAIN}\ngPLink: {links}[LDAP://{odd};0]\n"));
        let src = AdSource::with_connection(&sys, &cfg, connection(), MACHINE_CCACHE_FILE.into(), false);
        src.fingerprint(&Principal::Machine).unwrap();
        assert_eq!(terms(&fake), [0, 0, 2, 0], "{:?}", fake.commands());
        assert!(fake.ran(&format!("{LDAP_SEARCH}{odd} -s base")), "{:?}", fake.commands());
    }

    #[test]
    fn dn_keys_ignore_case_and_spaces() {
        assert_eq!(dn_key("cn={ab},cn=policies, cn = System,DC=corp"), dn_key("CN={AB},CN=Policies,CN=System,DC=corp"));
        assert_ne!(dn_key("OU=a\\,b,DC=corp"), dn_key("OU=a,OU=b,DC=corp"));
        // Only U+0020 is a space around a separator; U+00A0 is part of the name.
        assert_ne!(dn_key("OU=\u{a0}Linux,DC=corp"), dn_key("OU=Linux,DC=corp"));
        assert_ne!(dn_key("OU=Linux\u{a0},DC=corp"), dn_key("OU=Linux,DC=corp"));
    }

    /// AC4/AC5 (parity-trusted-roots): the enterprise roots and the NTAuth store come
    /// from Public Key Services in the configuration partition, read as the computer;
    /// every value of a multi-valued cACertificate counts, and a missing container is empty.
    #[test]
    fn pki_certificates_come_from_public_key_services() {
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
        let src = AdSource::with_connection(&sys, &cfg, connection(), "FILE:/var/lib/lgp/machine.ccache".into(), false);
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        const P: &str = "ldapsearch -LLL -o ldif-wrap=no -o nettimeout=5 -l 5 -Q -N -Y GSSAPI -H ldap://dc1.corp.example.com -b ";
        const PKS: &str = "CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com";
        fake.respond(
            &format!("{P}CN=Certification Authorities,{PKS} -s one (objectClass=certificationAuthority) cACertificate"),
            0,
            &format!("dn: CN=Corp Root,CN=Certification Authorities,{PKS}\ncACertificate:: {}\ncACertificate:: {}\n\ndn: CN=Old Root,CN=Certification Authorities,{PKS}\ncACertificate:: {}\n", b64(b"one"), b64(b"two"), b64(b"three")),
        );
        assert_eq!(src.pki_certificates(PkiStore::RootCas).unwrap(), [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
        fake.respond(&format!("{P}CN=NTAuthCertificates,{PKS} -s base (objectClass=*) cACertificate"), 32, "");
        assert!(src.pki_certificates(PkiStore::NtAuth).unwrap().is_empty());
        fake.respond(&format!("{P}CN=NTAuthCertificates,{PKS} -s base"), 255, "Can't contact LDAP server");
        assert!(src.pki_certificates(PkiStore::NtAuth).is_err(), "unreachable is an error, not an empty store");
        let searches = fake.cmds_of("ldapsearch");
        assert!(searches.iter().all(|c| c.env.iter().any(|(k, v)| k == "KRB5CCNAME" && v == "FILE:/var/lib/lgp/machine.ccache")));
    }
}
