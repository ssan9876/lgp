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
//!    only removePolicy items. Nothing is reverted when lgp cannot tell whether
//!    the item still applies: its GPO could not be read (or the refresh is
//!    offline and the GPO is not in the cache), or its targeting depends on a
//!    fact lgp does not know. An item whose target changed (another group or
//!    account) has its old target reverted first.
//! 4. Applies the others in order, and records what each item changed
//!    ([`Records`]), then lets the handler write batched changes
//!    ([`Handler::finish`]). A record goes only once its revert was written;
//!    a revert that failed, or that a safety rail refused, keeps its record and
//!    is tried again (and reported) at every refresh.
//!
//! Every item's outcome (applied, skipped, failed, removed) goes to
//! `lgp result` as an [`ItemResult`].

pub mod drives;
pub mod environment;
pub mod files;
pub mod folders;
pub mod fsops;
pub mod local_users_groups;
pub mod scheduled_tasks;
pub mod shortcuts;
pub mod vars;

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
    /// The item has no removePolicy: the record only remembers its target
    /// (renames), and is dropped, not reverted, when the item goes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tattoo: bool,
    /// Why the item's removal has not happened yet (refused by a safety rail, or
    /// failed): `lgp leave` names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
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

/// Why an item's part of the batched changes was not written ([`Handler::finish`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfinished {
    Failed(String),
    /// A safety rail refused it.
    Refused(String),
}

/// One preference type.
pub trait Handler {
    /// What the type records per item to revert it exactly.
    type Record: Serialize + DeserializeOwned + Default + Clone;

    /// How `lgp result` names an item of this type.
    fn kind(&self, item: &Item) -> String {
        item.tag.clone()
    }

    /// Whether `record` is about the object `item` targets now. When not (the
    /// item was edited to target another group, or the account was replaced),
    /// the old record is reverted as if its item had gone, and the item starts
    /// a fresh one.
    fn same_target(&self, _ctx: &CseCtx, _item: &PrefItem, _record: &Self::Record) -> bool {
        true
    }

    /// Sees the items that will be applied, in order (lowest precedence first),
    /// before any is: for types whose items override each other by name.
    fn prepare(&mut self, _ctx: &CseCtx, _items: &[&PrefItem]) {}

    /// Applies one item, updating `record` with every change it makes (also
    /// when it then fails, so a partial change can still be reverted).
    /// `Ok(Some(why))`: deliberately not applied (a safety rail, an
    /// unsupported setting); `why` becomes a warning.
    fn apply(&mut self, ctx: &mut CseCtx, item: &PrefItem, record: &mut Self::Record) -> Result<Option<String>>;

    /// Undoes what `record` says the item `key` changed. `Ok(None)`: undone,
    /// or queued for [`Handler::finish`]; the record goes once `finish`
    /// reports nothing for `key`. `Ok(Some(why))`: a safety rail refused; the
    /// record is kept and `why` is reported at every refresh. An error keeps the
    /// record so the next refresh tries again.
    fn revert(&mut self, ctx: &mut CseCtx, key: &str, record: &Self::Record) -> Result<Option<String>>;

    /// Writes changes batched over the whole refresh (applies and reverts).
    /// Returns the items whose part was not written: `(key, why)`.
    fn finish(&mut self, _ctx: &mut CseCtx) -> Vec<(String, Unfinished)> {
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
    /// Targeting depends on unknown facts: neither applied nor reverted.
    Unknown(String),
}

/// Runs one preference type: decide, revert what stopped applying, apply, finish.
pub fn process<H: Handler>(ctx: &mut CseCtx, scope: Scope, rel: &str, handler: &mut H) -> Result<Outcome> {
    let owner = ctx.owner.clone();
    let mut records: Records<H::Record> = ctx.state.cse_get(&owner);
    let once_key = runonce_key(ctx.user.map(|u| u.name.as_str()));
    let mut ran_once: BTreeSet<String> = ctx.state.cse_get(&once_key);
    let (items, mut unreadable) = load(ctx, scope, rel);
    if ctx.target.offline {
        // The GPO list comes from the cache: a GPO that was not read (not cached, or
        // stale) may well still apply, so what its items did stays.
        let read: BTreeSet<String> = ctx.gpo_dirs.iter().map(|g| g.applied.guid.to_ascii_uppercase()).collect();
        unreadable.extend(records.items.values().map(|r| r.gpo.clone()).filter(|g| !read.contains(g)));
    }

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
                    Targeting::Unknown(why) => Decision::Unknown(why),
                    Targeting::Unsupported(f) => Decision::Unsupported(f),
                }
            })
            .collect()
    };
    let keep: BTreeSet<String> = items
        .iter()
        .zip(&decisions)
        .filter(|(_, d)| matches!(d, Decision::Apply | Decision::AppliedOnce | Decision::Unknown(_)))
        .map(|(pi, _)| pi.key.clone())
        .collect();

    // An item edited to target something else: its old record is reverted below
    // (under a key of its own), and the item starts afresh.
    for (pi, decision) in items.iter().zip(&decisions) {
        let Some(rec) = records.items.get(&pi.key) else { continue };
        if !matches!(decision, Decision::Apply) || handler.same_target(ctx, pi, &rec.record) {
            continue;
        }
        let rec = records.items.remove(&pi.key).expect("present");
        if !rec.tattoo {
            ctx.warnings.push(format!(
                "{} {:?} (GPO {}): the item now targets something else; what it did to its old target is removed first",
                rec.kind, pi.item.name, pi.gpo_name
            ));
            records.next += 1;
            records.items.insert(format!("{}#{}", pi.key, records.next), rec);
        }
    }

    let mut errors = 0usize;
    let mut by_key: BTreeMap<String, (usize, bool)> = BTreeMap::new();

    // Removals first, newest first, so a later item can re-create what an older one removes.
    let mut stale: Vec<(String, Recorded<H::Record>)> =
        records.items.iter().filter(|(k, r)| !keep.contains(k.as_str()) && !unreadable.contains(&r.gpo)).map(|(k, r)| (k.clone(), r.clone())).collect();
    stale.sort_by_key(|(_, r)| std::cmp::Reverse(r.seq));
    // A removal has a result of its own (`<key>#revert`): the item may still be in the
    // file (disabled, targeted out) with a "skipped" result under its key.
    let mut reverts: BTreeMap<String, String> = BTreeMap::new();
    let mut pending: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (key, rec) in stale {
        if rec.tattoo {
            records.items.remove(&key);
            continue;
        }
        let rkey = format!("{key}#revert");
        let mut result = ItemResult { gpo: rec.gpo_name.clone(), kind: rec.kind.clone(), name: rec.name.clone(), outcome: ItemOutcome::Removed, detail: None };
        match handler.revert(ctx, &rkey, &rec.record) {
            Ok(None) => {
                pending.insert(key.clone(), None);
            }
            Ok(Some(why)) => {
                ctx.warnings.push(format!("{} {:?} (GPO {}): not removed: {why}; tried again at the next refresh", rec.kind, rec.name, rec.gpo_name));
                result.outcome = ItemOutcome::Skipped;
                result.detail = Some(format!("not removed: {why}"));
                pending.insert(key.clone(), Some(why));
            }
            Err(e) => {
                errors += 1;
                result.outcome = ItemOutcome::Failed;
                result.detail = Some(format!("not removed (tried again at the next refresh): {e:#}"));
                pending.insert(key.clone(), Some(format!("{e:#}")));
            }
        }
        by_key.insert(rkey.clone(), (ctx.items.len(), false));
        reverts.insert(rkey, key);
        ctx.items.push(result);
    }

    let applying: Vec<&PrefItem> = items.iter().zip(&decisions).filter(|(_, d)| matches!(d, Decision::Apply)).map(|(pi, _)| pi).collect();
    handler.prepare(ctx, &applying);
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
            Decision::Unknown(why) => {
                ctx.warnings.push(format!(
                    "{kind} {:?} (GPO {}): item-level targeting cannot be evaluated: {why}; the item is neither applied nor removed",
                    pi.item.name, pi.gpo_name
                ));
                result.detail = Some(format!("targeting not known: {why}"));
            }
            Decision::Apply => {
                let existing = records.items.get(&pi.key);
                let mut record = existing.map(|r| r.record.clone()).unwrap_or_default();
                let seq = existing.map(|r| r.seq);
                let outcome = handler.apply(ctx, pi, &mut record);
                let seq = seq.unwrap_or_else(|| {
                    records.next += 1;
                    records.next
                });
                // Tattooed items are recorded too (their target, for renames); they are never reverted.
                records.items.insert(
                    pi.key.clone(),
                    Recorded {
                        gpo: pi.gpo_guid.clone(),
                        gpo_name: pi.gpo_name.clone(),
                        kind,
                        name: pi.item.name.clone(),
                        seq,
                        tattoo: !pi.item.remove_policy,
                        pending: None,
                        record,
                    },
                );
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

    for (key, why) in handler.finish(ctx) {
        if let Some(record_key) = reverts.get(&key) {
            let text = match &why {
                Unfinished::Failed(e) | Unfinished::Refused(e) => e.clone(),
            };
            pending.entry(record_key.clone()).or_default().get_or_insert(text);
        }
        let Some(&(i, bypass)) = by_key.get(&key) else {
            match why {
                Unfinished::Failed(e) => {
                    errors += 1;
                    ctx.warnings.push(e);
                }
                Unfinished::Refused(w) => ctx.warnings.push(w),
            }
            continue;
        };
        let item = &mut ctx.items[i];
        let removal = item.outcome == ItemOutcome::Removed;
        match why {
            Unfinished::Failed(_) if item.outcome == ItemOutcome::Failed => {}
            Unfinished::Failed(e) => {
                item.outcome = ItemOutcome::Failed;
                item.detail = Some(if removal { format!("not removed (tried again at the next refresh): {e}") } else { failure(&e, bypass) });
                if !bypass {
                    errors += 1;
                }
            }
            Unfinished::Refused(w) if matches!(item.outcome, ItemOutcome::Applied | ItemOutcome::Removed) => {
                let w = if removal { format!("not removed: {w}") } else { w };
                ctx.warnings.push(format!("{} {:?} (GPO {}): {w}", item.kind, item.name, item.gpo));
                item.outcome = ItemOutcome::Skipped;
                item.detail = Some(w);
            }
            Unfinished::Refused(_) => {}
        }
    }
    // A revert counts once it is written: only then does its record go. Otherwise
    // the record keeps why, for `lgp leave`.
    for (key, why) in pending {
        match why {
            None => {
                records.items.remove(&key);
            }
            Some(why) => {
                if let Some(r) = records.items.get_mut(&key) {
                    r.pending = Some(why);
                }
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

/// The preference items whose removal is still pending in a CSE's state
/// (`State::cse[owner]`), one line each with the reason; `None` when the state
/// is not a preference CSE's.
pub fn pending_removals(state: &serde_json::Value) -> Option<Vec<String>> {
    let records: Records<serde_json::Value> = serde_json::from_value(state.clone()).ok()?;
    if records.items.is_empty() {
        return None;
    }
    Some(
        records
            .items
            .values()
            .filter(|r| !r.tattoo)
            .map(|r| format!("{} {:?} (GPO {}): {}", r.kind, r.name, r.gpo_name, r.pending.as_deref().unwrap_or("not removed yet")))
            .collect(),
    )
}

/// The preference variables lgp knows ([`gpp::vars`]): the computer's, and in a
/// user refresh the user's (`%Temp%` too: it is not known in computer scope). `%SystemDrive%` and `%HomeDrive%` are empty, so the
/// Windows paths built on them map to Linux paths ([`gpp::vars::linux_path`]).
pub fn variables(ctx: &CseCtx) -> gpp::vars::Vars {
    let mut v = gpp::vars::Vars::new();
    let none = BTreeSet::new();
    if let Some(name) = SysFacts::new(ctx, &none).computer_name(true) {
        v.set("ComputerName", name);
    }
    if let Some(cfg) = ctx.cfg {
        v.set("DomainName", cfg.domain.clone());
    }
    v.set("SystemDrive", "");
    if let Some(u) = ctx.user {
        // Not for the computer: /tmp is anyone's, so a path in it would let a user
        // plant what a root task or a computer setting uses.
        for name in ["TempDir", "Temp", "Tmp"] {
            v.set(name, "/tmp");
        }
        let sam = crate::source::Principal::sam_account_name(&u.name);
        for name in ["LogonUser", "UserName"] {
            v.set(name, sam);
        }
        for name in ["UserProfile", "HomePath"] {
            v.set(name, u.home.clone());
        }
        v.set("HomeDrive", "");
    }
    v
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

    fn member_of(&self, user_context: bool, sid: &str, name: &str, local: bool) -> Option<bool> {
        if local {
            // A group of this computer (BUILTIN\Administrators...): only users are members, through NSS.
            let (Some(user), true) = (self.user, user_context) else { return Some(false) };
            let Some(group) = local_users_groups::linux_group_for(self.sys, self.distro, sid, name) else { return Some(false) };
            let out = self.sys.query(Cmd::new("id").args(["-nG", &user.name]).timeout_secs(30)).ok().filter(|o| o.ok())?;
            return Some(out.stdout.split_whitespace().any(|g| g == group));
        }
        if user_context && self.target.user.is_none() {
            // Computer preferences run as SYSTEM on Windows: "the user is in group X"
            // is false there, not unknown.
            log::debug!("FilterGroup {name:?} with userContext=\"1\" in a computer refresh: false (there is no user)");
            return Some(false);
        }
        // No SID (lgp matches groups by SID), a SID that does not parse, or a token
        // never read from the domain: not known.
        let id = self.identity(user_context)?;
        let sid = sid.parse::<Sid>().ok()?;
        Some(id.sids.as_ref()?.contains(&sid))
    }

    fn user_is(&self, sid: &str, name: &str) -> Option<bool> {
        let user = self.target.user.as_ref()?;
        if !sid.is_empty() {
            let sid = sid.parse::<Sid>().ok()?;
            return Some(user.sid.as_ref()? == &sid);
        }
        Some(!name.is_empty() && strip_domain(name).eq_ignore_ascii_case(crate::source::Principal::sam_account_name(&user.name)))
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
        fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &ThingRecord) -> Result<Option<String>> {
            ctx.sys.remove_file(&record.path).map(|_| None)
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
        let tattoo: Vec<_> = st.items.values().map(|r| (r.name.as_str(), r.tattoo)).collect();
        assert_eq!(tattoo, vec![("kept", true), ("removed", false)]);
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
    fn user_in_group_is_false_in_a_computer_refresh() {
        // GPMC's default for a Security Group target is "user in group"; computer
        // preferences run as SYSTEM, which is in no such group.
        let group = |not: &str| {
            format!(r#"<FilterGroup bool="AND" not="{not}" name="CORP\X" sid="S-1-5-21-1-2-3-515" userContext="1" primaryGroup="0" localGroup="0"/>"#)
        };
        let mut h = Harness::new();
        gpo(&mut h, "G", &things(&[thing("in", "1", "v", "", &group("0")), thing("not-in", "2", "v", "", &group("1"))]));
        let r = h.run(&ThingsCse);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let o: Vec<_> = r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect();
        assert_eq!(o, vec![("in", ItemOutcome::Skipped), ("not-in", ItemOutcome::Applied)]);
        assert!(h.file("/etc/things/not-in").is_some());

        // In a user refresh the user's token decides (unknown here: never read).
        h.target.user = Some(Identity { name: "jdoe".into(), ..Default::default() });
        let r = h.run(&ThingsCse);
        assert!(r.items.iter().all(|i| i.detail.as_deref().is_some_and(|d| d.starts_with("targeting not known"))), "{:?}", r.items);
    }

    #[test]
    fn unknown_targeting_neither_applies_nor_removes() {
        // A removePolicy item for computers NOT in group X, and one for computers in Y.
        let group = |sid: &str, not: &str| {
            format!(r#"<FilterGroup bool="AND" not="{not}" name="CORP\X" sid="{sid}" userContext="0" primaryGroup="0" localGroup="0"/>"#)
        };
        let mut h = Harness::new();
        let items = [
            thing("not-in-x", "1", "v", r#"removePolicy="1""#, &group("S-1-5-21-1-2-3-999", "1")),
            thing("in-y", "2", "v", r#"removePolicy="1""#, &group("S-1-5-21-1-2-3-515", "0")),
        ];
        gpo(&mut h, "G", &things(&items));
        h.run(&ThingsCse);
        assert!(h.file("/etc/things/not-in-x").is_some() && h.file("/etc/things/in-y").is_some());

        // First offline refresh after an upgrade: the old RSoP had no token.
        h.target.computer.sids = None;
        std::fs::write(h.sys.path("/etc/things/in-y"), "changed locally").unwrap();
        let r = h.run(&ThingsCse);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file("/etc/things/not-in-x").is_some(), "not removed");
        assert_eq!(h.file("/etc/things/in-y").as_deref(), Some("changed locally"), "not applied");
        assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped && i.detail.as_deref().unwrap().starts_with("targeting not known")), "{:?}", r.items);
        assert_eq!(r.warnings.iter().filter(|w| w.contains("neither applied nor removed")).count(), 2, "{:?}", r.warnings);
        let st: Records<ThingRecord> = h.state.cse_get("gpp-things");
        assert_eq!(st.items.len(), 2, "records kept");

        // A group filter without a SID is not known either, negated or not.
        h.target.computer.sids = Some(vec![Sid::well_known("S-1-5-21-1-2-3-515")]);
        h.gpo_dirs.clear();
        gpo(&mut h, "G", &things(&[thing("not-in-x", "1", "v", r#"removePolicy="1""#, &group("", "1"))]));
        let r = h.run(&ThingsCse);
        assert!(h.file("/etc/things/not-in-x").is_some());
        assert_eq!(
            r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect::<Vec<_>>(),
            vec![("in-y", ItemOutcome::Removed), ("not-in-x", ItemOutcome::Skipped)]
        );
    }

    #[test]
    fn offline_refresh_keeps_what_uncached_gpos_did() {
        let mut h = Harness::new();
        gpo(&mut h, "A", &things(&[thing("a", "1", "v", r#"removePolicy="1""#, "")]));
        gpo(&mut h, "B", &things(&[thing("b", "2", "v", r#"removePolicy="1""#, "")]));
        h.run(&ThingsCse);
        // Offline, and GPO B is not in the cache (or its copy is stale): it may still apply.
        h.target.offline = true;
        h.gpo_dirs.retain(|g| g.applied.name == "A");
        let r = h.run(&ThingsCse);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file("/etc/things/b").is_some(), "{:?}", r.items);
        let st: Records<ThingRecord> = h.state.cse_get("gpp-things");
        assert_eq!(st.items.len(), 2);
        // Online again, B really is gone: now it is removed.
        h.target.offline = false;
        h.run(&ThingsCse);
        assert!(h.file("/etc/things/b").is_none());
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
        assert_eq!(f.member_of(false, "S-1-5-21-1-2-3-515", "", false), Some(true));
        assert_eq!(f.member_of(false, "S-1-5-21-1-2-3-999", "", false), Some(false));
        assert_eq!(f.member_of(true, "S-1-5-21-1-2-3-515", "", false), None, "the user's token is unknown");
        assert_eq!(f.member_of(false, "", "CORP\\Domain Computers", false), None, "lgp matches groups by SID");
        assert_eq!(f.user_is("S-1-5-21-1-2-3-1500", ""), Some(true));
        assert_eq!(f.user_is("", "CORP\\JDOE"), Some(true));
        assert!(f.path_exists("/proc/sys/kernel/hostname", false));
        assert!(!f.path_exists("C:\\Windows", true));
        assert_eq!(f.dn(false).as_deref(), Some("CN=LINUX01,OU=Servers,OU=Linux,DC=corp,DC=example,DC=com"));
    }
}
