//! Group Policy Preferences: the layer every preference type shares.
//!
//! A preference CSE implements [`Handler`] for its item type and calls
//! [`process`], which does what the Windows Group Policy Preferences engine does:
//!
//! 1. Reads `<GPO>/{Machine,User}/Preferences/<Type>/<Type>.xml` from every
//!    applied GPO, in link order (lowest precedence first), items in file
//!    order, so for the same target the later item wins ([`load`]).
//! 2. Decides for each item whether it applies: not when disabled, not when its
//!    item-level targeting is false, and not when it uses a filter lgp cannot
//!    evaluate (a warning names it). Targeting facts come from [`SysFacts`].
//! 3. Reverts the items that stopped applying and had "Remove this item when it
//!    is no longer applied" (`removePolicy="1"`): GPO unlinked or filtered out,
//!    item deleted or disabled, targeting now false. Their per-item records in
//!    the state say exactly what lgp changed. Items without that option are
//!    never reverted ("tattooed"), as on Windows; `lgp leave` therefore reverts
//!    only removePolicy items.
//! 4. Applies the others in order, and records what each removePolicy item
//!    changed ([`Records`]), then lets the handler write batched changes
//!    ([`Handler::finish`]).
//!
//! Every item's outcome (applied, skipped, failed, removed) goes to
//! `lgp result` as an [`ItemResult`].

pub mod local_users_groups;

use super::{CseCtx, Outcome, Target};
use crate::ad::sysvol::find_case_insensitive;
use crate::config::Config;
use crate::distro::Distro;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::{self, targeting::strip_domain, Facts, Item, Targeting};
use lgp_core::sid::Sid;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// State key of the "Apply once and do not reapply" ids already applied
/// (`gpp-runonce`, or `gpp-runonce:<user>` for a user). These are memory, not
/// changes to undo: `lgp leave` does not wait for them to empty.
pub const RUNONCE_KEY: &str = "gpp-runonce";

pub fn runonce_key(user: Option<&str>) -> String {
    match user {
        Some(u) => format!("{RUNONCE_KEY}:{u}"),
        None => RUNONCE_KEY.to_owned(),
    }
}

/// Whether a state key holds RunOnce memory rather than changes to revert.
pub fn is_runonce_key(key: &str) -> bool {
    key == RUNONCE_KEY || key.starts_with(&format!("{RUNONCE_KEY}:"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemOutcome {
    Applied,
    /// Not applied: disabled, targeting false or unsupported, refused, or a
    /// type or setting lgp does not support.
    Skipped,
    Failed,
    /// Reverted because it stopped applying (removePolicy).
    Removed,
}

impl ItemOutcome {
    pub fn label(self) -> &'static str {
        match self {
            ItemOutcome::Applied => "applied",
            ItemOutcome::Skipped => "skipped",
            ItemOutcome::Failed => "FAILED",
            ItemOutcome::Removed => "removed",
        }
    }
}

/// One preference item in `lgp result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemResult {
    /// GPO display name.
    pub gpo: String,
    /// "Local user", "Local group", ...
    pub kind: String,
    /// The item's name as GPMC shows it.
    pub name: String,
    pub outcome: ItemOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// An item read from a GPO.
#[derive(Debug, Clone)]
pub struct PrefItem {
    pub gpo_guid: String,
    pub gpo_name: String,
    pub item: Item,
    /// `{GPO GUID}/{item uid}`: identifies the item across refreshes.
    pub key: String,
}

/// What a removePolicy item changed, so that removing it is exact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recorded<R> {
    pub gpo: String,
    pub gpo_name: String,
    pub kind: String,
    pub name: String,
    /// Order of first application: removals run newest first.
    pub seq: u64,
    pub record: R,
}

/// A preference CSE's state (`State::cse[owner]`): the records of the
/// removePolicy items that applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Records<R> {
    #[serde(default = "BTreeMap::new")]
    pub items: BTreeMap<String, Recorded<R>>,
    #[serde(default)]
    pub next: u64,
}

impl<R> Default for Records<R> {
    fn default() -> Self {
        Records { items: BTreeMap::new(), next: 0 }
    }
}

/// One preference type.
pub trait Handler {
    /// What the type records per item to revert it exactly.
    type Record: Serialize + DeserializeOwned + Default + Clone;

    /// How `lgp result` names an item of this type.
    fn kind(&self, item: &Item) -> String {
        item.tag.clone()
    }

    /// Applies one item, updating `record` with every change it makes (also
    /// when it then fails, so a partial change can still be reverted).
    /// `Ok(Some(why))`: deliberately not applied (a safety rail, an
    /// unsupported setting); `why` becomes a warning.
    fn apply(&mut self, ctx: &mut CseCtx, item: &PrefItem, record: &mut Self::Record) -> Result<Option<String>>;

    /// Undoes what `record` says the item `key` changed. `Ok` drops the record
    /// (also when a safety rail refuses, with a warning); an error keeps it so
    /// the next refresh tries again.
    fn revert(&mut self, ctx: &mut CseCtx, key: &str, record: &Self::Record) -> Result<()>;

    /// Writes changes batched over the whole refresh. Returns the items whose
    /// part failed: `(key, error)`.
    fn finish(&mut self, _ctx: &mut CseCtx) -> Vec<(String, String)> {
        Vec::new()
    }
}

/// Item key: `{GPO GUID}/{item uid}` (the tag and name when GPMC wrote no uid).
pub fn item_key(gpo_guid: &str, item: &Item) -> String {
    let id = if item.uid.trim().is_empty() { format!("{}:{}", item.tag, item.name) } else { item.uid.trim().to_ascii_uppercase() };
    format!("{}/{id}", gpo_guid.to_ascii_uppercase())
}

/// Reads `<scope>/Preferences/<rel>` from every applied GPO in order. Returns the
/// items and the GUIDs of the GPOs whose file could not be read (their items'
/// records are kept, not reverted).
pub fn load(ctx: &mut CseCtx, scope: Scope, rel: &str) -> (Vec<PrefItem>, BTreeSet<String>) {
    let path = format!("{}/Preferences/{rel}", scope.folder());
    let mut items = Vec::new();
    let mut unreadable = BTreeSet::new();
    for gd in ctx.gpo_dirs {
        let Some(file) = find_case_insensitive(&gd.dir, &path) else { continue };
        let parsed = std::fs::read(&file).map_err(|e| e.to_string()).and_then(|b| gpp::parse(&b).map_err(|e| e.to_string()));
        match parsed {
            Ok(f) => items.extend(f.items.into_iter().map(|item| PrefItem {
                gpo_guid: gd.applied.guid.to_ascii_uppercase(),
                gpo_name: gd.applied.name.clone(),
                key: item_key(&gd.applied.guid, &item),
                item,
            })),
            Err(e) => {
                ctx.warnings.push(format!("GPO {}: cannot read {path}: {e}; its items are left as they are", gd.applied.name));
                unreadable.insert(gd.applied.guid.to_ascii_uppercase());
            }
        }
    }
    (items, unreadable)
}

enum Decision {
    Apply,
    Skip(String),
    Unsupported(String),
    AppliedOnce,
}

/// Runs one preference type: decide, revert what stopped applying, apply, finish.
pub fn process<H: Handler>(ctx: &mut CseCtx, scope: Scope, rel: &str, handler: &mut H) -> Result<Outcome> {
    let owner = ctx.owner.clone();
    let mut records: Records<H::Record> = ctx.state.cse_get(&owner);
    let once_key = runonce_key(ctx.user.map(|u| u.name.as_str()));
    let mut ran_once: BTreeSet<String> = ctx.state.cse_get(&once_key);
    let (items, unreadable) = load(ctx, scope, rel);

    let decisions: Vec<Decision> = {
        let facts = SysFacts::new(ctx, &ran_once);
        items
            .iter()
            .map(|pi| {
                if pi.item.disabled {
                    return Decision::Skip("disabled".into());
                }
                match gpp::evaluate(&pi.item.filters, &facts) {
                    Targeting::Apply => Decision::Apply,
                    Targeting::NotTargeted => Decision::Skip("item-level targeting is false".into()),
                    Targeting::AppliedOnce => Decision::AppliedOnce,
                    Targeting::Unsupported(f) => Decision::Unsupported(f),
                }
            })
            .collect()
    };
    let keep: BTreeSet<&str> =
        items.iter().zip(&decisions).filter(|(_, d)| matches!(d, Decision::Apply | Decision::AppliedOnce)).map(|(pi, _)| pi.key.as_str()).collect();

    let mut errors = 0usize;
    let mut by_key: BTreeMap<String, (usize, bool)> = BTreeMap::new();

    // Removals first, newest first, so a later item can re-create what an older one removes.
    let mut stale: Vec<(String, Recorded<H::Record>)> =
        records.items.iter().filter(|(k, r)| !keep.contains(k.as_str()) && !unreadable.contains(&r.gpo)).map(|(k, r)| (k.clone(), r.clone())).collect();
    stale.sort_by_key(|(_, r)| std::cmp::Reverse(r.seq));
    for (key, rec) in stale {
        let mut result = ItemResult { gpo: rec.gpo_name.clone(), kind: rec.kind.clone(), name: rec.name.clone(), outcome: ItemOutcome::Removed, detail: None };
        match handler.revert(ctx, &key, &rec.record) {
            Ok(()) => {
                records.items.remove(&key);
            }
            Err(e) => {
                errors += 1;
                result.outcome = ItemOutcome::Failed;
                result.detail = Some(format!("not removed (tried again at the next refresh): {e:#}"));
            }
        }
        by_key.insert(key, (ctx.items.len(), false));
        ctx.items.push(result);
    }

    let mut once_pending: Vec<(String, Vec<String>)> = Vec::new();
    for (pi, decision) in items.iter().zip(decisions) {
        let kind = handler.kind(&pi.item);
        let mut result = ItemResult { gpo: pi.gpo_name.clone(), kind: kind.clone(), name: pi.item.name.clone(), outcome: ItemOutcome::Skipped, detail: None };
        match decision {
            Decision::Skip(why) => result.detail = Some(why),
            Decision::AppliedOnce => result.detail = Some("applied once already (\"Apply once and do not reapply\")".into()),
            Decision::Unsupported(filter) => {
                ctx.warnings.push(format!(
                    "{kind} {:?} (GPO {}): item-level targeting uses {filter}, which lgp does not support; the item is not applied",
                    pi.item.name, pi.gpo_name
                ));
                result.detail = Some(format!("unsupported targeting: {filter}"));
            }
            Decision::Apply => {
                let mut record = records.items.get(&pi.key).map(|r| r.record.clone()).unwrap_or_default();
                let outcome = handler.apply(ctx, pi, &mut record);
                if pi.item.remove_policy {
                    let seq = match records.items.get(&pi.key) {
                        Some(r) => r.seq,
                        None => {
                            records.next += 1;
                            records.next
                        }
                    };
                    records.items.insert(
                        pi.key.clone(),
                        Recorded { gpo: pi.gpo_guid.clone(), gpo_name: pi.gpo_name.clone(), kind, name: pi.item.name.clone(), seq, record },
                    );
                } else {
                    // Not to be removed later: forget what it changed (tattoo).
                    records.items.remove(&pi.key);
                }
                match outcome {
                    Ok(None) => {
                        result.outcome = ItemOutcome::Applied;
                        let ids = gpp::run_once_ids(&pi.item.filters);
                        if !ids.is_empty() {
                            once_pending.push((pi.key.clone(), ids));
                        }
                    }
                    Ok(Some(why)) => {
                        ctx.warnings.push(format!("{} {:?} (GPO {}): {why}", result.kind, pi.item.name, pi.gpo_name));
                        result.detail = Some(why);
                    }
                    Err(e) => {
                        result.outcome = ItemOutcome::Failed;
                        result.detail = Some(failure(&format!("{e:#}"), pi.item.bypass_errors));
                        if !pi.item.bypass_errors {
                            errors += 1;
                        }
                    }
                }
            }
        }
        by_key.insert(pi.key.clone(), (ctx.items.len(), pi.item.bypass_errors));
        ctx.items.push(result);
    }

    for (key, err) in handler.finish(ctx) {
        match by_key.get(&key) {
            Some(&(i, bypass)) if ctx.items[i].outcome != ItemOutcome::Failed => {
                ctx.items[i].outcome = ItemOutcome::Failed;
                ctx.items[i].detail = Some(failure(&err, bypass));
                if !bypass {
                    errors += 1;
                }
            }
            Some(_) => {}
            None => {
                errors += 1;
                ctx.warnings.push(err);
            }
        }
    }
    for (key, ids) in once_pending {
        if by_key.get(&key).is_some_and(|&(i, _)| ctx.items[i].outcome == ItemOutcome::Applied) {
            ran_once.extend(ids.into_iter().map(|id| id.to_ascii_uppercase()));
        }
    }

    if records.items.is_empty() {
        ctx.state.cse.remove(&owner);
    } else {
        ctx.state.cse_set(&owner, &records);
    }
    if ran_once.is_empty() {
        ctx.state.cse.remove(&once_key);
    } else {
        ctx.state.cse_set(&once_key, &ran_once);
    }
    if errors > 0 {
        bail!("{errors} preference item(s) failed");
    }
    if ctx.items.is_empty() {
        return Ok(Outcome::NotApplicable("no preference items".into()));
    }
    Ok(Outcome::Applied)
}

fn failure(err: &str, bypass: bool) -> String {
    if bypass {
        format!("{err} (ignored: the item does not stop processing on errors)")
    } else {
        err.to_owned()
    }
}

/// Item-level targeting facts from the system and the refresh.
pub struct SysFacts<'a> {
    sys: &'a Sys,
    cfg: Option<&'a Config>,
    distro: &'a Distro,
    target: &'a Target,
    user: Option<&'a super::UserInfo>,
    ran_once: &'a BTreeSet<String>,
    addresses: OnceCell<Vec<IpAddr>>,
}

impl<'a> SysFacts<'a> {
    pub fn new<'b: 'a>(ctx: &CseCtx<'b>, ran_once: &'a BTreeSet<String>) -> Self {
        SysFacts { sys: ctx.sys, cfg: ctx.cfg, distro: ctx.distro, target: ctx.target, user: ctx.user, ran_once, addresses: OnceCell::new() }
    }

    fn hostname(&self) -> String {
        let read = |p: &str| self.sys.read_string_opt(p).ok().flatten().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        read("/proc/sys/kernel/hostname").or_else(|| read("/etc/hostname")).unwrap_or_default()
    }

    fn identity(&self, user_context: bool) -> Option<&'a super::Identity> {
        if user_context {
            self.target.user.as_ref()
        } else {
            Some(&self.target.computer)
        }
    }
}

/// Parses `ip -o addr show`: `2: eth0    inet 10.0.0.5/24 brd ...`.
pub fn parse_ip_addr(out: &str) -> Vec<IpAddr> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut words = line.split_whitespace();
        while let Some(w) = words.next() {
            if w == "inet" || w == "inet6" {
                if let Some(a) = words.next().and_then(|a| a.split('/').next()).and_then(|a| a.parse().ok()) {
                    v.push(a);
                }
            }
        }
    }
    v
}

impl Facts for SysFacts<'_> {
    fn computer_name(&self, netbios: bool) -> Option<String> {
        let host = self.hostname();
        if netbios {
            let account = self.cfg.map(|c| c.computer_account.trim_end_matches('$').to_owned()).filter(|a| !a.is_empty());
            return account.or_else(|| host.split('.').next().map(str::to_ascii_uppercase)).filter(|n| !n.is_empty());
        }
        if host.is_empty() {
            return None;
        }
        Some(match self.cfg {
            Some(c) if !host.contains('.') => format!("{host}.{}", c.domain),
            _ => host,
        })
    }

    fn member_of(&self, user_context: bool, sid: &str, name: &str, local: bool) -> bool {
        if local {
            // A group of this computer (BUILTIN\Administrators...): only users are members, through NSS.
            let (Some(user), true) = (self.user, user_context) else { return false };
            let Some(group) = local_users_groups::linux_group_for(self.sys, self.distro, sid, name) else { return false };
            let out = self.sys.query(Cmd::new("id").args(["-nG", &user.name]).timeout_secs(30));
            return out.is_ok_and(|o| o.ok() && o.stdout.split_whitespace().any(|g| g == group));
        }
        let Some(id) = self.identity(user_context) else { return false };
        if sid.is_empty() {
            log::debug!("FilterGroup {name:?} has no SID; lgp matches groups by SID");
            return false;
        }
        let Ok(sid) = sid.parse::<Sid>() else { return false };
        id.sids.as_ref().is_some_and(|sids| sids.contains(&sid))
    }

    fn user_is(&self, sid: &str, name: &str) -> bool {
        let Some(user) = &self.target.user else { return false };
        if !sid.is_empty() {
            return sid.parse::<Sid>().ok().is_some_and(|s| user.sid.as_ref() == Some(&s));
        }
        !name.is_empty() && strip_domain(name).eq_ignore_ascii_case(crate::source::Principal::sam_account_name(&user.name))
    }

    fn dn(&self, user_context: bool) -> Option<String> {
        self.identity(user_context).and_then(|i| i.dn.clone())
    }

    fn site(&self) -> Option<String> {
        self.target.site.clone()
    }

    fn addresses(&self) -> Vec<IpAddr> {
        self.addresses
            .get_or_init(|| match self.sys.query(Cmd::new("ip").args(["-o", "addr", "show"]).timeout_secs(30)) {
                Ok(o) if o.ok() => parse_ip_addr(&o.stdout),
                _ => Vec::new(),
            })
            .clone()
    }

    fn path_exists(&self, path: &str, folder: bool) -> bool {
        // Windows paths (C:\..., \\server\..., %VAR%\...) exist on no Linux computer.
        if !path.starts_with('/') {
            return false;
        }
        let p = self.sys.path(path);
        if folder {
            p.is_dir()
        } else {
            p.is_file()
        }
    }

    fn variable(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn ran_once(&self, id: &str) -> bool {
        self.ran_once.contains(&id.to_ascii_uppercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::Harness;
    use crate::cse::{Cse, CseStatus, GpoDir, Identity};
    use lgp_core::resolve::AppliedGpo;

    /// A test preference type: `<Thing name="..."><Properties action="U" value="..."/></Thing>`
    /// writes `/etc/things/<name>` and records whether it created it.
    struct Things;

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct ThingRecord {
        path: String,
    }

    impl Handler for Things {
        type Record = ThingRecord;
        fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut ThingRecord) -> Result<Option<String>> {
            let value = pi.item.prop("value");
            if value == "fail" {
                bail!("cannot write");
            }
            if value == "refuse" {
                return Ok(Some("refused".into()));
            }
            record.path = format!("/etc/things/{}", pi.item.name);
            ctx.sys.write_file(&record.path, value.as_bytes(), 0o644)?;
            Ok(None)
        }
        fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &ThingRecord) -> Result<()> {
            ctx.sys.remove_file(&record.path)
        }
    }

    struct ThingsCse;
    impl Cse for ThingsCse {
        fn id(&self) -> &'static str {
            "gpp-things"
        }
        fn name(&self) -> &'static str {
            "Things"
        }
        fn scope(&self) -> Scope {
            Scope::Machine
        }
        fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
            process(ctx, Scope::Machine, "Things/Things.xml", &mut Things)
        }
    }

    fn gpo(h: &mut Harness, name: &str, xml: &str) {
        let dir = h.dir.path().join(format!("gpo-{name}"));
        std::fs::create_dir_all(dir.join("Machine/Preferences/Things")).unwrap();
        std::fs::write(dir.join("Machine/Preferences/Things/Things.xml"), xml).unwrap();
        let guid = format!("{{{}}}", name.to_ascii_uppercase());
        h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "dom".into(), enforced: false, version: 1 }, dir });
    }

    fn thing(name: &str, uid: &str, value: &str, extra: &str, filters: &str) -> String {
        format!(r#"<Thing clsid="{{T}}" name="{name}" uid="{{{uid}}}" {extra}><Properties action="U" value="{value}"/><Filters>{filters}</Filters></Thing>"#)
    }

    fn things(items: &[String]) -> String {
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Things clsid=\"{{R}}\">{}</Things>", items.concat())
    }

    #[test]
    fn link_order_then_file_order_later_wins() {
        let mut h = Harness::new();
        gpo(&mut h, "Domain", &things(&[thing("a", "1", "domain", "", ""), thing("b", "2", "domain", "", "")]));
        gpo(&mut h, "OU", &things(&[thing("a", "3", "ou-first", "", ""), thing("a", "4", "ou-second", "", "")]));
        let r = h.run(&ThingsCse);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert_eq!(h.file("/etc/things/a").as_deref(), Some("ou-second"));
        assert_eq!(h.file("/etc/things/b").as_deref(), Some("domain"));
        let order: Vec<_> = r.items.iter().map(|i| (i.gpo.as_str(), i.outcome)).collect();
        assert_eq!(order, vec![("Domain", ItemOutcome::Applied), ("Domain", ItemOutcome::Applied), ("OU", ItemOutcome::Applied), ("OU", ItemOutcome::Applied)]);
    }

    #[test]
    fn remove_policy_reverts_and_tattoo_stays() {
        let mut h = Harness::new();
        gpo(&mut h, "G", &things(&[thing("kept", "1", "x", "", ""), thing("removed", "2", "y", r#"removePolicy="1""#, "")]));
        h.run(&ThingsCse);
        assert!(h.file("/etc/things/kept").is_some() && h.file("/etc/things/removed").is_some());
        let st: Records<ThingRecord> = h.state.cse_get("gpp-things");
        assert_eq!(st.items.len(), 1, "only removePolicy items are recorded");
        assert!(crate::state::holds_records(&h.state.cse["gpp-things"]));

        // GPO unlinked.
        h.gpo_dirs.clear();
        let r = h.run(&ThingsCse);
        assert_eq!(h.file("/etc/things/kept").as_deref(), Some("x"), "tattooed");
        assert_eq!(h.file("/etc/things/removed"), None);
        assert_eq!(r.items.len(), 1);
        assert_eq!((r.items[0].name.as_str(), r.items[0].outcome), ("removed", ItemOutcome::Removed));
        assert!(!h.state.cse.contains_key("gpp-things"), "nothing left to revert");
    }

    #[test]
    fn disabled_targeted_out_and_unsupported_items_stop_applying() {
        let site = |s: &str| format!(r#"<FilterSite bool="AND" not="0" name="{s}"/>"#);
        for (extra, filters, why) in [
            (r#"removePolicy="1" disabled="1""#, String::new(), "disabled"),
            (r#"removePolicy="1""#, site("Branch"), "item-level targeting is false"),
            (r#"removePolicy="1""#, r#"<FilterWmi bool="AND" not="1" query="x"/>"#.to_string(), "unsupported targeting: FilterWmi"),
        ] {
            let mut h = Harness::new();
            gpo(&mut h, "G", &things(&[thing("t", "1", "v", r#"removePolicy="1""#, &site("Default-First-Site-Name"))]));
            h.run(&ThingsCse);
            assert!(h.file("/etc/things/t").is_some());
            h.gpo_dirs.clear();
            gpo(&mut h, "G", &things(&[thing("t", "1", "v", extra, &filters)]));
            let r = h.run(&ThingsCse);
            assert_eq!(h.file("/etc/things/t"), None, "{why}");
            let outcomes: Vec<_> = r.items.iter().map(|i| (i.outcome, i.detail.clone())).collect();
            assert_eq!(outcomes, vec![(ItemOutcome::Removed, None), (ItemOutcome::Skipped, Some(why.to_string()))]);
            assert_eq!(r.warnings.iter().any(|w| w.contains("FilterWmi") && w.contains("not applied")), why.starts_with("unsupported"), "{:?}", r.warnings);
        }
    }

    #[test]
    fn group_targeting_uses_the_token() {
        let mut h = Harness::new();
        let group = |sid: &str| format!(r#"<FilterGroup bool="AND" not="0" name="CORP\X" sid="{sid}" userContext="0" primaryGroup="0" localGroup="0"/>"#);
        gpo(&mut h, "G", &things(&[thing("in", "1", "v", "", &group("S-1-5-21-1-2-3-515")), thing("out", "2", "v", "", &group("S-1-5-21-1-2-3-999"))]));
        h.run(&ThingsCse);
        assert!(h.file("/etc/things/in").is_some());
        assert!(h.file("/etc/things/out").is_none());
        // Unknown token (never online): no group matches.
        h.target.computer = Identity { name: "LINUX01$".into(), ..Default::default() };
        std::fs::remove_file(h.sys.path("/etc/things/in")).unwrap();
        h.run(&ThingsCse);
        assert!(h.file("/etc/things/in").is_none());
    }

    #[test]
    fn run_once_applies_once_and_is_not_removed() {
        let mut h = Harness::new();
        let once = r#"<FilterRunOnce hidden="1" not="0" bool="AND" id="{6b1c0e4f-0a2d-4c5e-9f7a-1b2c3d4e5f60}"/>"#;
        gpo(&mut h, "G", &things(&[thing("once", "1", "v", r#"removePolicy="1""#, once)]));
        let r = h.run(&ThingsCse);
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied);
        let ids: BTreeSet<String> = h.state.cse_get(RUNONCE_KEY);
        assert_eq!(ids, BTreeSet::from(["{6B1C0E4F-0A2D-4C5E-9F7A-1B2C3D4E5F60}".to_string()]));

        std::fs::write(h.sys.path("/etc/things/once"), "changed locally").unwrap();
        let r = h.run(&ThingsCse);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped);
        assert!(r.items[0].detail.as_deref().unwrap().contains("applied once"));
        assert_eq!(h.file("/etc/things/once").as_deref(), Some("changed locally"), "not reapplied and not removed");
        assert!(is_runonce_key(RUNONCE_KEY) && is_runonce_key("gpp-runonce:jdoe") && !is_runonce_key("gpp-things"));
    }

    #[test]
    fn failures_bypass_errors_refusals_and_unreadable_files() {
        let mut h = Harness::new();
        gpo(
            &mut h,
            "G",
            &things(&[
                thing("bad", "1", "fail", "", ""),
                thing("ignored", "2", "fail", r#"bypassErrors="1""#, ""),
                thing("refused", "3", "refuse", "", ""),
                thing("good", "4", "ok", r#"removePolicy="1""#, ""),
            ]),
        );
        let r = h.run(&ThingsCse);
        assert_eq!(r.status, CseStatus::Error);
        assert_eq!(r.detail.as_deref(), Some("1 preference item(s) failed"));
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Failed, ItemOutcome::Failed, ItemOutcome::Skipped, ItemOutcome::Applied]);
        assert!(r.items[1].detail.as_deref().unwrap().contains("ignored"));
        assert!(r.warnings.iter().any(|w| w.contains("refused")));
        assert_eq!(h.file("/etc/things/good").as_deref(), Some("ok"));

        // The file is now corrupt: its items' records are kept, not reverted.
        std::fs::write(h.gpo_dirs[0].dir.join("Machine/Preferences/Things/Things.xml"), "<Things><oops></Things>").unwrap();
        let r = h.run(&ThingsCse);
        assert!(r.warnings.iter().any(|w| w.contains("cannot read")), "{:?}", r.warnings);
        assert_eq!(h.file("/etc/things/good").as_deref(), Some("ok"));
    }

    #[test]
    fn facts_from_the_system() {
        let mut h = Harness::new();
        h.put("/proc/sys/kernel/hostname", "linux01\n");
        h.fake.respond("ip -o addr show", 0, "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 10.0.5.20/24 brd 10.0.5.255 scope global eth0\n2: eth0    inet6 fd00::20/64 scope global\n");
        h.target.user = Some(Identity { name: "jdoe".into(), sid: Some(Sid::well_known("S-1-5-21-1-2-3-1500")), ..Default::default() });
        let ran = BTreeSet::new();
        let ctx = CseCtx {
            sys: &h.sys,
            settings: lgp_core::defs::Settings::new(lgp_core::defs::Definitions::builtin(), &h.reg),
            state: &mut h.state,
            distro: &h.distro,
            cfg: Some(&h.cfg),
            directory: None,
            gpo_dirs: &[],
            user: None,
            target: &h.target,
            changes: Vec::new(),
            warnings: Vec::new(),
            items: Vec::new(),
            owner: "t".into(),
        };
        let f = SysFacts::new(&ctx, &ran);
        assert_eq!(f.computer_name(true).as_deref(), Some("LINUX01"));
        assert_eq!(f.computer_name(false).as_deref(), Some("linux01.corp.example.com"));
        assert_eq!(f.addresses().len(), 3);
        assert!(f.member_of(false, "S-1-5-21-1-2-3-515", "", false));
        assert!(!f.member_of(true, "S-1-5-21-1-2-3-515", "", false), "the user's token is unknown");
        assert!(f.user_is("S-1-5-21-1-2-3-1500", ""));
        assert!(f.user_is("", "CORP\\JDOE"));
        assert!(f.path_exists("/proc/sys/kernel/hostname", false));
        assert!(!f.path_exists("C:\\Windows", true));
        assert_eq!(f.dn(false).as_deref(), Some("CN=LINUX01,OU=Servers,OU=Linux,DC=corp,DC=example,DC=com"));
    }
}
