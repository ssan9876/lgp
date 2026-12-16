//! Restricted Groups (Computer Configuration > Policies > Windows Settings >
//! Security Settings > Restricted Groups): the `[Group Membership]` section of
//! each applied GPO's `GptTmpl.inf`.
//!
//! ```text
//! *S-1-5-32-544__Memberof =
//! *S-1-5-32-544__Members = *S-1-5-21-...-1104, CORP\jdoe, admin
//! *S-1-5-21-...-1110__Memberof = *S-1-5-32-544
//! *S-1-5-21-...-1110__Members =
//! ```
//!
//! * `<group>__Members = a, b`: "Members of this group". The members become
//!   **exactly** the list: the listed ones are added, every other member is
//!   removed; an empty value empties the group (within the rails below). For one
//!   group, the GPO with precedence that has a `__Members` line wins as a whole:
//!   lists are not merged across GPOs.
//! * `<group>__Memberof = x, y`: "This group is a member of". Adds `<group>` to
//!   x and y and removes nothing; additive across GPOs (and with `__Members`).
//!
//! Entries are a SID (`*S-1-5-...`) or a name. The mapping is the one of the
//! Local Users and Groups preference ([`crate::cse::gpp::local_users_groups`]):
//! Administrators (S-1-5-32-544) is `sudo` or `wheel`, Users (S-1-5-32-545) is
//! `users`, other built-in groups and principals have no Linux counterpart and are
//! skipped with a warning; domain SIDs are named by the domain (LDAP) and every
//! account is then found through NSS (SSSD), as NSS spells it. Linux groups cannot
//! contain groups: a group (domain or local) in Administrators gets the
//! administrators' sudo rights in its own part of `/etc/sudoers.d/lgp-admins`; in
//! another group it is skipped with a warning. lgp cannot change a domain group's
//! members: `__Members` of a domain group, and `__Memberof` into one, are skipped.
//!
//! **Safety rails**, on top of the preference's:
//!
//! * root is never removed from a group; system accounts (local, uid outside
//!   `UID_MIN`..`UID_MAX`) are never added or removed; no user is removed from
//!   their primary group.
//! * **The administrators group never loses its last local administrator.** A
//!   local account from `UID_MIN` to `UID_MAX` that can log in with a password
//!   (a password hash that is not locked, not expired or inactive, a shell
//!   `/etc/shells` lists that is not nologin, false, true or git-shell): if the
//!   group has one, it keeps at least one (the lowest uid: "kept <user>: last
//!   local administrator"). If it has none (a cloud image whose account logs in
//!   with a key only), every local member who may log in (the same without the
//!   password and `/etc/shells`) stays. Domain users and groups do not count, so
//!   a domain outage cannot shut every administrator out. Nor is the group ever
//!   left with no member and no sudo group. The same holds for Debian's `admin`
//!   group when `/etc/sudoers` names it. "Before" is before lgp changed the group.
//! * Reverting (no line asks for a member lgp added) goes back to the members from
//!   before: the member goes while a local member who may log in stays, or if none
//!   could before either. A member a rail keeps then is said once and recorded as
//!   kept (`GroupRecord::kept`): its removal is not tried again at every refresh.
//! * An entry lgp cannot resolve now (offline, a name NSS does not find) holds
//!   back the group's removals (members, and the preference's sudo groups left
//!   out): what is resolved is added, and what lgp added that no line names any
//!   more still goes. A SID the domain does not know is skipped with a warning.
//! * Additions are written first, then the sudo rights, then removals; the state
//!   is saved around each change, so a crash loses no record.
//!
//! **Revert**: every addition and removal is recorded with the account's uid and
//! whether it is local or a domain one; when a line no longer applies, and on
//! `lgp leave`, lgp puts back the members it removed and removes the ones it
//! added (not the ones that were there before), each only if the account of
//! that name is still the one recorded, and takes its sudo part out. Windows
//! leaves Restricted Groups in place (tattooing); lgp does not.
//!
//! **With the Local Users and Groups preference**: Security Settings apply after
//! preferences, as on Windows. A group that a `__Members` line sets is Restricted
//! Groups' alone: preference items that change its members are skipped as
//! overridden (and their removal waits). `lgp-admins` is composed from both
//! parts: the preference's part (what its items ask, kept whole), minus the
//! groups an administrators `__Members` line leaves out (commented out), plus
//! Restricted Groups' part; each reverts only its own part. A member that a
//! `__Memberof` line adds is never removed by a preference item, and one a
//! preference item adds too stays when Restricted Groups goes. So the two never
//! undo each other at every refresh.

use super::{SecState, Templates, ID};
use crate::cse::gpp::local_users_groups::{
    admin_group, is_expired, local_group, local_user, login_defs, preference_members, settle_preference_added, shadow_field, sudoers_groups,
    sudoers_reads_dropins, write_admin_sudo, AdminSudo, Member, PwEntry, Resolver, ADMINISTRATORS_SID, ADMIN_SUDOERS, USERS_SID,
};
use crate::cse::gpp::{ItemOutcome, ItemResult};
use crate::cse::groups::nss_name;
use crate::cse::CseCtx;
use crate::distro::Distro;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use lgp_core::sid::Sid;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How `lgp result` names these items.
pub const KIND: &str = "Restricted Groups";
const SECTION: &str = "Group Membership";

/// One member lgp added or removed, and which account it was: only that account
/// is put back or taken out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// A local account (`/etc/passwd`); else a domain one (NSS).
    pub local: bool,
    /// The entry of the line that asked for it (an added member).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub line: String,
}

impl Entry {
    fn new(sys: &Sys, name: &str, line: Option<&String>) -> Entry {
        let now = account(sys, name);
        Entry { name: name.to_owned(), uid: now.map(|a| a.0), local: now.is_some_and(|a| a.1), line: line.cloned().unwrap_or_default() }
    }

    /// Whether the account called so now is the one recorded.
    fn matches(&self, now: Option<(u32, bool)>) -> bool {
        now.is_some_and(|(uid, local)| local == self.local && self.uid.is_none_or(|u| u == uid))
    }
}

/// The account `name` is now: its uid, and whether it is local. `None`: none.
fn account(sys: &Sys, name: &str) -> Option<(u32, bool)> {
    if let Some(u) = local_user(sys, name) {
        return Some((u.uid, true));
    }
    let out = sys.query(Cmd::new("getent").args(["passwd", name]).timeout_secs(30)).ok()?;
    if !out.ok() {
        return None;
    }
    let uid = out.stdout.lines().next()?.split(':').nth(2)?.trim().parse().ok()?;
    Some((uid, false))
}

fn has(v: &[Entry], name: &str) -> bool {
    v.iter().any(|e| e.name == name)
}

fn take(v: &mut Vec<Entry>, name: &str) -> bool {
    let before = v.len();
    v.retain(|e| e.name != name);
    v.len() != before
}

/// What lgp did to one local group (`SecState::restricted`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Members lgp added that were not members before.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<Entry>,
    /// Members lgp removed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<Entry>,
    /// The GPO whose `__Members` line sets the members (the preference leaves the group alone).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// Members `__Memberof` lines add (the preference never removes them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memberof: Vec<String>,
    /// The GPOs of the lines, for `lgp result` once they are gone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gpo: String,
    /// Members lgp added that a rail kept when their removal was reverted: no longer
    /// lgp's to remove (not tried again), listed by `lgp result` while they stay.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<Entry>,
    /// The group as it was before lgp changed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Before>,
}

/// A group before lgp changed it: its members and (administrators) the groups
/// with the administrators' sudo rights.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Before {
    pub members: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sudo: Vec<String>,
}

impl GroupRecord {
    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.exact.is_none() && self.memberof.is_empty() && self.kept.is_empty()
    }
}

/// Restricted Groups' part of the Security Settings state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RgState {
    /// By local group name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupRecord>,
    /// The groups of Restricted Groups' part of `lgp-admins`, with the entry of
    /// the line that asked for each (kept while a line cannot be resolved).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sudo: BTreeMap<String, String>,
    /// Groups of that part a rail kept when reverting (removing them would leave
    /// nobody with administrator rights): not tried again, listed by `lgp result`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sudo_kept: Vec<String>,
}

impl RgState {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.sudo.is_empty() && self.sudo_kept.is_empty()
    }
}

/// What Restricted Groups sets, for the Local Users and Groups preference, which
/// runs first and must not undo it.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    /// Local groups a `__Members` line sets, with the GPO.
    pub exact: BTreeMap<String, String>,
    /// Members `__Memberof` lines add, by group.
    pub keep: BTreeMap<String, BTreeSet<String>>,
    /// Members Restricted Groups added, by group.
    pub added: BTreeMap<String, BTreeSet<String>>,
}

impl Overrides {
    /// Why a preference item must leave `group` alone, if so.
    pub fn overridden(&self, group: &str) -> Option<String> {
        self.exact.get(group).map(|gpo| format!("overridden by Restricted Groups (Security Settings, GPO {gpo}), which sets the members of group {group}"))
    }

    /// Whether Restricted Groups adds `member` to `group`.
    pub fn adds(&self, group: &str, member: &str) -> bool {
        self.keep.get(group).is_some_and(|m| m.contains(member))
    }

    /// Whether Restricted Groups added `member` to `group` (it was not a member before).
    pub fn added(&self, group: &str, member: &str) -> bool {
        self.added.get(group).is_some_and(|m| m.contains(member))
    }
}

/// What Restricted Groups sets at this refresh: the groups from the templates (or,
/// when they cannot be read, from the last refresh), the `__Memberof` members from
/// the last refresh. Nothing on `lgp leave`, where everything is reverted.
pub fn overrides(ctx: &CseCtx) -> Result<Overrides> {
    let mut o = Overrides::default();
    if ctx.target.leaving {
        return Ok(o);
    }
    let st: SecState = ctx.state.cse_get(ID)?;
    for (g, r) in &st.restricted.groups {
        if !r.memberof.is_empty() {
            o.keep.insert(g.clone(), r.memberof.iter().cloned().collect());
        }
        if !r.added.is_empty() {
            o.added.insert(g.clone(), r.added.iter().map(|e| e.name.clone()).collect());
        }
    }
    let t = super::load(ctx)?;
    if t.hold.is_some() {
        o.exact = st.restricted.groups.iter().filter_map(|(g, r)| r.exact.clone().map(|gpo| (g.clone(), gpo))).collect();
        return Ok(o);
    }
    let computer = Resolver::new(ctx).computer;
    for l in lines(&t) {
        if l.form == Some(Form::Members) {
            if let Target::Local { name, .. } = target(ctx.sys, ctx.distro, &computer, &l.group) {
                o.exact.insert(name, l.gpo.clone());
            }
        }
    }
    Ok(o)
}

// ------------------------------------------------------------------- reading

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Members,
    Memberof,
}

/// One `[Group Membership]` line of one GPO.
#[derive(Debug, Clone)]
struct RgLine {
    gpo: String,
    key: String,
    /// The group part of the key (`*S-1-5-32-544`, `CORP\Linux Admins`).
    group: String,
    /// `None`: the key ends in neither `__Members` nor `__Memberof`.
    form: Option<Form>,
    entries: Vec<String>,
}

/// Every line of every GPO, lowest precedence first; within a GPO the first line
/// of each key (as secedit reads them).
fn lines(t: &Templates) -> Vec<RgLine> {
    let mut out = Vec::new();
    for (gpo, inf) in &t.docs {
        let Some(sec) = inf.section(SECTION) else { continue };
        for l in sec.settings() {
            let key = l.key.clone().unwrap_or_default();
            let (group, form) = match key.rfind("__") {
                Some(i) => {
                    let suffix = &key[i + 2..];
                    let form = if suffix.eq_ignore_ascii_case("Members") {
                        Some(Form::Members)
                    } else if suffix.eq_ignore_ascii_case("Memberof") {
                        Some(Form::Memberof)
                    } else {
                        None
                    };
                    (key[..i].trim().to_owned(), form)
                }
                None => (key.clone(), None),
            };
            let entries = l.fields().into_iter().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty()).collect();
            out.push(RgLine { gpo: gpo.name.clone(), key, group, form, entries });
        }
    }
    out
}

/// The group a key or a `__Memberof` entry names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A local group: its name, whether it is the administrators group, and how
    /// Windows calls it (`Administrators`).
    Local {
        name: String,
        admin: bool,
        shown: String,
    },
    Domain,
    /// A name that is no local group (it may be a domain group).
    Unknown(String),
    /// No Linux counterpart, with why.
    Missing(String),
}

fn target(sys: &Sys, distro: &Distro, computer: &str, raw: &str) -> Target {
    let raw = raw.trim();
    let admin = || match admin_group(sys, distro) {
        Some(name) => Target::Local { name, admin: true, shown: "Administrators".into() },
        None => Target::Missing("this computer has no administrators group (sudo or wheel)".into()),
    };
    let users = || match local_group(sys, "users") {
        Some(_) => Target::Local { name: "users".into(), admin: false, shown: "Users".into() },
        None => Target::Missing("this computer has no users group".into()),
    };
    if let Some(sid) = raw.strip_prefix('*') {
        let sid = sid.trim().to_ascii_uppercase();
        return match sid.as_str() {
            ADMINISTRATORS_SID => admin(),
            USERS_SID => users(),
            s if s.starts_with("S-1-5-21-") => Target::Domain,
            s => Target::Missing(format!("built-in group {s} has no Linux counterpart")),
        };
    }
    let (domain, base) = match raw.rsplit_once('\\') {
        Some((d, b)) => (Some(d.trim()), b.trim()),
        None => (None, raw),
    };
    let builtin = domain.is_some_and(|d| d.eq_ignore_ascii_case("BUILTIN"));
    if domain.is_some_and(|d| !builtin && !d.eq_ignore_ascii_case(computer)) {
        return Target::Domain;
    }
    if base.eq_ignore_ascii_case("Administrators") {
        return admin();
    }
    if base.eq_ignore_ascii_case("Users") {
        return users();
    }
    if builtin {
        return Target::Missing(format!("built-in group {raw} has no Linux counterpart"));
    }
    match local_group(sys, base) {
        Some(g) => Target::Local { admin: admin_group(sys, distro).as_deref() == Some(g.name.as_str()), shown: g.name.clone(), name: g.name },
        None => Target::Unknown(base.to_owned()),
    }
}

/// A member entry or the principal of a `__Memberof` line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Who {
    User(String),
    Group(String),
    /// Never has a Linux counterpart: skipped with a warning.
    Skip(String),
    /// Not resolved now: the group is left as it is.
    Hold(String),
}

fn principal(ctx: &CseCtx, resolver: &Resolver, raw: &str) -> Who {
    let raw = raw.trim();
    let found = |m: Member| match m {
        Member::User(u) => Who::User(u),
        Member::Group(g) => Who::Group(g),
        Member::Unknown(why) => Who::Hold(format!("{raw}: {why}")),
    };
    if let Some(sid) = raw.strip_prefix('*') {
        let sid = sid.trim().to_ascii_uppercase();
        if !sid.starts_with("S-1-5-21-") {
            return Who::Skip(format!("built-in or well-known principal {sid} has no Linux counterpart"));
        }
        if sid.parse::<Sid>().is_err() {
            return Who::Skip(format!("{raw} is not a SID"));
        }
        let Some(dir) = ctx.directory else {
            return Who::Hold(format!("{raw}: the domain cannot be asked for its name (offline)"));
        };
        let sam = match dir.sid_name(&sid) {
            Ok(Some(n)) => n,
            // The domain answered: there is no such account to wait for.
            Ok(None) => return Who::Skip(format!("{raw}: the domain has no account with this SID")),
            Err(e) => return Who::Hold(format!("{raw}: {e:#}")),
        };
        if resolver.domain.is_empty() {
            return Who::Hold(format!("{raw} ({sam}): the domain is not known"));
        }
        // Qualified, so that a local account of the same name never stands for it.
        return found(resolver.resolve_member(ctx.sys, &format!("{}\\{sam}", resolver.domain), &sid));
    }
    if let Some((d, _)) = raw.rsplit_once('\\') {
        if d.eq_ignore_ascii_case("BUILTIN") || d.eq_ignore_ascii_case("NT AUTHORITY") {
            return Who::Skip(format!("built-in principal {raw} has no Linux counterpart"));
        }
    }
    found(resolver.resolve_member(ctx.sys, raw, ""))
}

/// What the lines ask of one local group.
#[derive(Debug, Default)]
struct Want {
    shown: String,
    admin: bool,
    /// The winning `__Members` line: its GPO, its users and (administrators) groups.
    exact: Option<(String, BTreeSet<String>, BTreeSet<String>)>,
    /// Users and (administrators) groups `__Memberof` lines add, and their GPOs.
    adds: BTreeSet<String>,
    sudo: BTreeSet<String>,
    gpos: Vec<String>,
    /// The entry of the line that asks for each member and sudo group.
    asked: BTreeMap<String, String>,
    /// Every entry of the lines, resolved or not ([`norm`]).
    raw: BTreeSet<String>,
    /// Why the group cannot be fully applied (an entry not resolved now).
    hold: Vec<String>,
    /// Entries skipped.
    notes: Vec<String>,
}

impl Want {
    fn listed(&self) -> BTreeSet<String> {
        let mut s = self.adds.clone();
        if let Some((_, users, _)) = &self.exact {
            s.extend(users.iter().cloned());
        }
        s
    }

    fn sudo_groups(&self) -> BTreeSet<String> {
        let mut s = self.sudo.clone();
        if let Some((_, _, groups)) = &self.exact {
            s.extend(groups.iter().cloned());
        }
        s
    }

    /// Whether a line may ask for what `line` named: it does, or one cannot be
    /// resolved now and the entry (or its line) is still there.
    fn may_ask(&self, name: &str, line: &str) -> bool {
        self.listed().contains(name) || self.sudo_groups().contains(name) || (!self.hold.is_empty() && (line.is_empty() || self.raw.contains(&norm(line))))
    }

    fn gpo(&self) -> String {
        let mut g: Vec<&str> = self.exact.iter().map(|e| e.0.as_str()).collect();
        for x in &self.gpos {
            if !g.contains(&x.as_str()) {
                g.push(x);
            }
        }
        g.join(", ")
    }
}

/// How `lgp result` names a line: its key, with a domain SID named by the domain
/// (`LGP Ops__Members`), or without its `*` when the domain cannot name it.
fn line_name(ctx: &CseCtx, l: &RgLine) -> String {
    let (Some(i), Some(sid)) = (l.key.rfind("__"), l.group.strip_prefix('*').map(str::trim)) else { return l.key.clone() };
    if !sid.to_ascii_uppercase().starts_with("S-1-5-21-") {
        return l.key.clone();
    }
    let name = ctx.directory.and_then(|d| d.sid_name(sid).ok().flatten()).unwrap_or_else(|| sid.to_owned());
    format!("{name}{}", &l.key[i..])
}

/// An entry as written in a line, for comparing lines across refreshes.
fn norm(entry: &str) -> String {
    entry.trim().to_uppercase()
}

/// Reads the lines into what each local group should become; lines that change
/// nothing are reported in `items`.
fn wants(ctx: &mut CseCtx, t: &Templates, items: &mut Vec<ItemResult>) -> BTreeMap<String, Want> {
    let resolver = Resolver::new(ctx);
    let all = lines(t);
    let mut wants: BTreeMap<String, Want> = BTreeMap::new();
    let mut winners: BTreeMap<String, usize> = BTreeMap::new();
    let mut skip = |ctx: &mut CseCtx, l: &RgLine, why: String, warn: bool| {
        let name = line_name(ctx, l);
        if warn {
            ctx.warnings.push(format!("{KIND} {name:?} (GPO {}): {why}", l.gpo));
        }
        items.push(ItemResult { gpo: l.gpo.clone(), kind: KIND.into(), name, outcome: ItemOutcome::Skipped, detail: Some(why) });
    };
    let is_domain_group = |ctx: &CseCtx, t: &Target| match t {
        Target::Domain => true,
        Target::Unknown(name) => nss_name(ctx.sys, "group", name).is_some(),
        _ => false,
    };
    for (i, l) in all.iter().enumerate() {
        let tgt = target(ctx.sys, ctx.distro, &resolver.computer, &l.group);
        match l.form {
            None => skip(ctx, l, "not a Restricted Groups line (the key ends in neither __Members nor __Memberof)".into(), true),
            Some(Form::Members) => match tgt {
                Target::Local { name, admin, shown } => {
                    if let Some(prev) = winners.insert(name.clone(), i) {
                        skip(ctx, &all[prev], format!("overridden by GPO {}, which has precedence: its list wins as a whole", l.gpo), false);
                    }
                    let w = wants.entry(name).or_default();
                    (w.shown, w.admin) = (shown, admin);
                }
                ref t if is_domain_group(ctx, t) => {
                    if l.entries.is_empty() {
                        // GPMC writes it next to every `__Memberof` line of a domain group.
                        skip(ctx, l, "a domain group: its members are managed in Active Directory".into(), false);
                    } else {
                        skip(ctx, l, "lgp cannot change the members of a domain group".into(), true);
                    }
                }
                Target::Unknown(name) => skip(ctx, l, format!("there is no group {name} on this computer"), true),
                Target::Missing(why) => skip(ctx, l, why, true),
                _ => {}
            },
            Some(Form::Memberof) => {
                if l.entries.is_empty() {
                    continue;
                }
                let mut who: Option<Who> = None;
                let mut skipped = Vec::new();
                for e in &l.entries {
                    let (name, admin, shown) = match target(ctx.sys, ctx.distro, &resolver.computer, e) {
                        Target::Local { name, admin, shown } => (name, admin, shown),
                        other => {
                            skipped.push(match other {
                                ref t if is_domain_group(ctx, t) => format!("{e}: lgp cannot change the members of a domain group"),
                                Target::Unknown(n) => format!("{e}: there is no group {n} on this computer"),
                                Target::Missing(why) => format!("{e}: {why}"),
                                _ => format!("{e}: not a local group"),
                            });
                            continue;
                        }
                    };
                    let who = who.get_or_insert_with(|| principal(ctx, &resolver, &l.group)).clone();
                    let w = wants.entry(name.clone()).or_default();
                    (w.shown, w.admin) = (shown, admin);
                    if !w.gpos.contains(&l.gpo) {
                        w.gpos.push(l.gpo.clone());
                    }
                    w.raw.insert(norm(&l.group));
                    match who {
                        Who::User(u) => {
                            w.asked.entry(u.clone()).or_insert_with(|| l.group.clone());
                            w.adds.insert(u);
                        }
                        Who::Group(g) if admin => {
                            w.asked.entry(g.clone()).or_insert_with(|| l.group.clone());
                            w.sudo.insert(g);
                        }
                        Who::Group(g) => {
                            let why = format!("{} ({g}) is a group, and Linux groups cannot contain groups; skipped", l.group);
                            ctx.warnings.push(format!("group {name}: {why}"));
                            w.notes.push(why);
                        }
                        Who::Skip(why) => {
                            ctx.warnings.push(format!("group {name}: {why}; skipped"));
                            w.notes.push(format!("{why}; skipped"));
                        }
                        Who::Hold(why) => w.hold.push(why),
                    }
                }
                if !skipped.is_empty() {
                    skip(ctx, l, skipped.join("; "), true);
                }
            }
        }
    }
    for (name, i) in winners {
        let l = &all[i];
        let w = wants.get_mut(&name).expect("a winner has a want");
        let (mut users, mut groups) = (BTreeSet::new(), BTreeSet::new());
        for e in &l.entries {
            w.raw.insert(norm(e));
            match principal(ctx, &resolver, e) {
                Who::User(u) => {
                    w.asked.insert(u.clone(), e.clone());
                    users.insert(u);
                }
                Who::Group(g) if w.admin => {
                    w.asked.insert(g.clone(), e.clone());
                    groups.insert(g);
                }
                Who::Group(g) => {
                    let why = format!("{e} ({g}) is a group, and Linux groups cannot contain groups; skipped");
                    ctx.warnings.push(format!("group {name}: {why}"));
                    w.notes.push(why);
                }
                Who::Skip(why) => {
                    ctx.warnings.push(format!("group {name}: {why}; skipped"));
                    w.notes.push(format!("{why}; skipped"));
                }
                Who::Hold(why) => w.hold.push(why),
            }
        }
        w.exact = Some((l.gpo.clone(), users, groups));
    }
    wants
}

// ------------------------------------------------------------------ applying

struct Facts {
    admin: Option<String>,
    /// Debian's `admin` group when `/etc/sudoers` gives it rights too (`%admin`)
    /// and it is not the administrators group: the administrators' rails apply to it.
    other_admin: Option<String>,
    uid_min: u32,
    uid_max: u32,
    /// Sudo reads `/etc/sudoers.d`: the groups in `lgp-admins` are administrators.
    sudo_counts: bool,
    /// The login shells `/etc/shells` lists, if there is one.
    shells: Option<Vec<String>>,
}

impl Facts {
    fn new(ctx: &CseCtx) -> Facts {
        let sys = ctx.sys;
        let admin = admin_group(sys, ctx.distro);
        let sudoers = sys.read_string_opt("/etc/sudoers").ok().flatten().unwrap_or_default();
        let other_admin = (admin.as_deref() != Some("admin") && local_group(sys, "admin").is_some() && sudoers_groups(&sudoers).iter().any(|g| g == "admin"))
            .then(|| "admin".to_owned());
        let shells = sys
            .read_string_opt("/etc/shells")
            .ok()
            .flatten()
            .map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_owned).collect());
        Facts {
            admin,
            other_admin,
            uid_min: login_defs(sys, "UID_MIN", 1000),
            uid_max: login_defs(sys, "UID_MAX", 60000),
            sudo_counts: sys.have("sudo") && sudoers_reads_dropins(sys),
            shells,
        }
    }

    /// A local account outside UID_MIN..UID_MAX (root included): never added or removed.
    fn system(&self, u: &PwEntry) -> bool {
        u.uid == 0 || u.uid < self.uid_min || u.uid > self.uid_max
    }

    /// The administrators group, or another group sudoers makes administrators.
    fn admins(&self, group: &str) -> bool {
        self.admin.as_deref() == Some(group) || self.other_admin.as_deref() == Some(group)
    }

    /// A local account that may be able to log in: not a system account, a login
    /// shell, not expired. Its uid.
    fn loose(&self, sys: &Sys, name: &str) -> Option<u32> {
        let u = local_user(sys, name)?;
        (!self.system(&u) && !bad_shell(&u.shell) && !is_expired(&shadow_field(sys, name, 7))).then_some(u.uid)
    }

    /// A local account that can log in with a password: [`Facts::loose`], a
    /// password hash that is not locked, not inactive, a shell `/etc/shells` lists.
    fn strict(&self, sys: &Sys, name: &str) -> Option<u32> {
        let uid = self.loose(sys, name)?;
        let shell = local_user(sys, name)?.shell;
        // An empty shell is /bin/sh.
        let shell = if shell.trim().is_empty() { "/bin/sh".to_owned() } else { shell.trim().to_owned() };
        if self.shells.as_ref().is_some_and(|s| !s.contains(&shell)) {
            return None;
        }
        let hash = shadow_field(sys, name, 1);
        if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
            return None;
        }
        (!inactive(sys, name)).then_some(uid)
    }
}

/// A shell nobody logs in with.
fn bad_shell(shell: &str) -> bool {
    matches!(shell.trim().rsplit('/').next(), Some("nologin" | "false" | "true" | "git-shell"))
}

/// Whether the password expired and the inactive days after it are over
/// (`/etc/shadow`): the account can no longer log in.
fn inactive(sys: &Sys, name: &str) -> bool {
    let num = |i| shadow_field(sys, name, i).parse::<i64>().ok();
    let (Some(last), Some(max), Some(inact)) = (num(2), num(4), num(6)) else { return false };
    if last <= 0 || !(0..99999).contains(&max) || inact < 0 {
        return false;
    }
    let today = (chrono::Local::now().date_naive() - chrono::NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid date")).num_days();
    today > last + max + inact
}

/// What a refresh did to one group, for `lgp result`.
#[derive(Debug, Default)]
struct Done {
    added: Vec<String>,
    removed: Vec<String>,
    /// Members a rail kept (or did not add), with why.
    kept: Vec<String>,
    sudo_added: Vec<String>,
    sudo_removed: Vec<String>,
}

impl Done {
    fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (what, v) in [
            ("added", &self.added),
            ("removed", &self.removed),
            ("sudo rights given to group", &self.sudo_added),
            ("sudo rights taken from group", &self.sudo_removed),
            ("kept", &self.kept),
        ] {
            if !v.is_empty() {
                out.push(format!("{what} {}", v.join(", ")));
            }
        }
        out
    }
}

fn push_once(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

/// Saves the state with `rec` as it is now: a crash between two changes loses no record.
fn checkpoint(ctx: &mut CseCtx, st: &SecState, group: &str, rec: &GroupRecord) {
    let mut snap = st.clone();
    snap.restricted.groups.insert(group.to_owned(), rec.clone());
    ctx.state.cse_set(ID, &snap);
    if let Err(e) = ctx.state.save(ctx.sys) {
        log::warn!("cannot save the state: {e:#}");
    }
}

/// Applies the Restricted Groups lines and reverts what no longer applies. Returns
/// the errors; one group failing does not stop the others.
pub fn apply(ctx: &mut CseCtx, t: &Templates, st: &mut SecState, items: &mut Vec<ItemResult>) -> Vec<String> {
    let sys = ctx.sys;
    let mut wants = wants(ctx, t, items);
    let facts = Facts::new(ctx);
    let file = AdminSudo::read(sys);
    let mut names: BTreeSet<String> = wants.keys().chain(st.restricted.groups.keys()).cloned().collect();
    let mut errors = Vec::new();
    match &facts.admin {
        Some(admin) => {
            if !file.restricted.is_empty() || file.exclusive || !st.restricted.sudo.is_empty() {
                names.insert(admin.clone());
            }
        }
        // No administrators group any more: Restricted Groups' sudo part goes all the same.
        None if !file.restricted.is_empty() || file.exclusive => {
            let sudo = AdminSudo { restricted: Vec::new(), exclusive: false, ..file.clone() };
            match write_admin_sudo(ctx, &sudo) {
                Ok(None) => {
                    let now = sudo.effective();
                    for s in file.effective().into_iter().filter(|s| !now.contains(s)) {
                        ctx.changes.push(format!("took administrator rights (sudo) from group {s} (Restricted Groups)"));
                    }
                    st.restricted.sudo.clear();
                }
                Ok(Some(why)) => errors.push(why),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        None => st.restricted.sudo.clear(),
    }
    for name in names {
        let want = wants.remove(&name).unwrap_or_default();
        let mut rec = st.restricted.groups.remove(&name).unwrap_or_default();
        let was = rec.clone();
        let mut done = Done::default();
        let result = converge(ctx, &facts, &name, &want, &mut rec, st, &mut done);
        let applies = want.exact.is_some() || !want.gpos.is_empty();
        let shown = if want.shown.is_empty() || want.shown == name { name.clone() } else { format!("{} ({name})", want.shown) };
        let mut detail = Vec::new();
        if let Some((gpo, users, groups)) = &want.exact {
            let mut list: Vec<String> = users.iter().cloned().collect();
            list.extend(groups.iter().map(|g| format!("group {g} (sudo rights)")));
            let list = if list.is_empty() { "none".to_owned() } else { list.join(", ") };
            detail.push(format!("members set by GPO {gpo}: {list}"));
        }
        let added: Vec<String> = want.adds.iter().cloned().chain(want.sudo.iter().map(|g| format!("group {g} (sudo rights)"))).collect();
        if !added.is_empty() {
            detail.push(format!("added by \"This group is a member of\": {}", added.join(", ")));
        }
        detail.extend(want.notes.iter().cloned());
        detail.extend(done.summary());
        let left = !rec.added.is_empty() || !rec.removed.is_empty();
        let outcome = match &result {
            Err(e) => {
                errors.push(format!("group {name}: {e:#}"));
                detail.push(format!("{e:#}"));
                Some(ItemOutcome::Failed)
            }
            Ok(()) if !want.hold.is_empty() => {
                let why = format!("not fully applied: {}; no member is removed until every entry is resolved", want.hold.join("; "));
                ctx.warnings.push(format!("{KIND}: group {name}: {why}"));
                detail.push(why);
                Some(ItemOutcome::Skipped)
            }
            Ok(()) if applies => Some(ItemOutcome::Applied),
            // No line asks anything of the group any more: what lgp did is reverted.
            Ok(()) if left => {
                detail.push("not fully reverted: tried again at the next refresh".into());
                Some(ItemOutcome::Skipped)
            }
            // Reverted, but for what a rail kept: said once with a warning, then only here.
            Ok(()) if !rec.kept.is_empty() || (facts.admin.as_deref() == Some(name.as_str()) && !st.restricted.sudo_kept.is_empty()) => {
                let mut kept: Vec<String> = rec.kept.iter().map(|e| e.name.clone()).collect();
                if facts.admin.as_deref() == Some(name.as_str()) {
                    kept.extend(st.restricted.sudo_kept.iter().map(|g| format!("group {g}'s sudo rights")));
                }
                detail.push(format!("kept by a safety rail when reverted, and no longer changed by lgp: {}", kept.join(", ")));
                Some(ItemOutcome::Removed)
            }
            Ok(()) if !done.summary().is_empty() || !was.added.is_empty() || !was.removed.is_empty() => Some(ItemOutcome::Removed),
            Ok(()) => None,
        };
        if let Some(outcome) = outcome {
            let gpo = if applies { want.gpo() } else { was.gpo.clone() };
            let detail = (!detail.is_empty()).then(|| detail.join("; "));
            items.push(ItemResult { gpo, kind: KIND.into(), name: shown, outcome, detail });
        }
        if applies {
            rec.gpo = want.gpo();
        }
        if ctx.target.leaving {
            // Nothing more to say about them once lgp is gone.
            rec.kept.clear();
        }
        // The administrators group's record (what it was before) stays while
        // Restricted Groups' sudo part does.
        let sudo_part = facts.admin.as_deref() == Some(name.as_str()) && {
            let f = AdminSudo::read(sys);
            !f.restricted.is_empty() || f.exclusive
        };
        if !rec.is_empty() || (sudo_part && rec.before.is_some()) {
            st.restricted.groups.insert(name, rec);
        }
    }
    errors
}

/// Makes one group what `want` asks (nothing asked: what it was before lgp),
/// within the rails, recording every addition and removal in `rec`.
fn converge(ctx: &mut CseCtx, f: &Facts, group: &str, want: &Want, rec: &mut GroupRecord, st: &mut SecState, done: &mut Done) -> Result<()> {
    let sys = ctx.sys;
    rec.exact = want.exact.as_ref().map(|e| e.0.clone());
    rec.memberof = want.adds.iter().cloned().collect();
    let is_admin = f.admin.as_deref() == Some(group);
    let Some(g) = local_group(sys, group) else {
        // Gone: nothing to put back.
        rec.added.clear();
        rec.removed.clear();
        rec.gid = None;
        return Ok(());
    };
    if rec.gid.is_some_and(|gid| gid != g.gid) {
        ctx.warnings.push(format!("group {group} has another gid than the group lgp changed; what lgp recorded for it is dropped"));
        rec.added.clear();
        rec.removed.clear();
    }
    rec.gid = Some(g.gid);
    let held = !want.hold.is_empty();
    let exact = want.exact.is_some();
    let live = g.members;
    if rec.before.is_none() && rec.added.is_empty() && rec.removed.is_empty() && rec.kept.is_empty() {
        let file = AdminSudo::read(sys);
        if !is_admin || (file.restricted.is_empty() && !file.exclusive) {
            let sudo = if is_admin { file.effective().into_iter().cloned().collect() } else { Vec::new() };
            rec.before = Some(Before { members: live.clone(), sudo });
        }
    }
    let listed = want.listed();
    let (pref_added, pref_removed) = preference_members(ctx.state, group)?;

    // Members lgp added that no line asks for any more go (that account only;
    // while an entry is not resolved, only those its line no longer names); those
    // it removed come back (that account only) unless the list still leaves them
    // out; the list is added; with `__Members` every other member goes, once
    // every entry is resolved.
    let mut add: Vec<String> = Vec::new();
    let mut remove: Vec<String> = Vec::new();
    // Removals that revert an addition of lgp's (no line asks for the member any more).
    let mut reverting: Vec<String> = Vec::new();
    rec.kept.retain(|e| live.contains(&e.name));
    for e in rec.added.clone() {
        if want.may_ask(&e.name, &e.line) {
            continue;
        }
        if !live.contains(&e.name) {
            take(&mut rec.added, &e.name);
            continue;
        }
        if pref_added.contains(&e.name) {
            // A preference item added it too: it stays, as the item's.
            take(&mut rec.added, &e.name);
            continue;
        }
        let now = account(sys, &e.name);
        if now.is_none() || e.matches(now) {
            push_once(&mut remove, &e.name);
            reverting.push(e.name.clone());
        } else {
            ctx.warnings.push(format!("{} stays in group {group}: it is not the account lgp added (another uid, or local instead of domain)", e.name));
            take(&mut rec.added, &e.name);
        }
    }
    for e in rec.removed.clone() {
        let left_out = exact && !listed.contains(&e.name);
        if live.contains(&e.name) {
            if !left_out {
                take(&mut rec.removed, &e.name); // back already
            }
            continue;
        }
        if left_out {
            continue;
        }
        let now = account(sys, &e.name);
        if e.matches(now) {
            push_once(&mut add, &e.name);
        } else {
            let why =
                if now.is_none() { "the account no longer exists" } else { "it is not the account lgp removed (another uid, or local instead of domain)" };
            ctx.warnings.push(format!("{} was not added back to group {group}: {why}", e.name));
            take(&mut rec.removed, &e.name);
        }
    }
    for m in &listed {
        if !live.contains(m) {
            push_once(&mut add, m);
        }
    }
    if exact && !held {
        for m in &live {
            if !listed.contains(m) {
                push_once(&mut remove, m);
            }
        }
    }

    // Rails.
    add.retain(|m| match local_user(sys, m) {
        Some(u) if f.system(&u) => {
            let why = format!("{m} not added: a system account (never changed)");
            ctx.warnings.push(format!("group {group}: {why}"));
            done.kept.push(why);
            false
        }
        _ => true,
    });
    remove.retain(|m| {
        let why = if m == "root" {
            Some("root is never removed".to_owned())
        } else {
            match local_user(sys, m) {
                Some(u) if f.system(&u) => Some("a system account (never changed)".to_owned()),
                Some(u) if u.gid == g.gid => Some(format!("{group} is the primary group of {m}")),
                _ => None,
            }
        };
        match why {
            Some(why) => {
                done.kept.push(format!("{m} ({why})"));
                false
            }
            None => true,
        }
    });

    // The sudo rights (administrators only): Restricted Groups' part is the groups
    // asked for; with `__Members` it also leaves out the preferences' groups it
    // does not list (they stay in the preferences' part, commented out).
    let before = AdminSudo::read(sys);
    let mut sudo = before.clone();
    if is_admin {
        let mut groups = want.sudo_groups();
        // Groups a rail kept when reverting stay while they are in the file.
        st.restricted.sudo_kept.retain(|s| before.restricted.contains(s));
        for s in &before.restricted {
            // Kept while a line that may name it cannot be resolved.
            if want.may_ask(s, st.restricted.sudo.get(s).map_or("", String::as_str)) || st.restricted.sudo_kept.contains(s) {
                groups.insert(s.clone());
            }
        }
        sudo.restricted = groups.into_iter().collect();
        // Leaving groups out is a removal: not while an entry is not resolved.
        sudo.exclusive = exact && (!held || before.exclusive);
    }

    // Members a rail keeps although lgp added them and no line asks for them any more.
    let mut rail_kept: Vec<String> = Vec::new();
    if f.admins(group) {
        let after = |remove: &[String]| -> Vec<String> { live.iter().filter(|m| !remove.contains(m)).chain(add.iter()).cloned().collect() };
        // The members from before lgp changed the group.
        let original: Vec<String> = live.iter().filter(|m| !has(&rec.added, m)).cloned().chain(rec.removed.iter().map(|e| e.name.clone())).collect();
        let now = after(&remove);
        let applying = remove.iter().any(|m| !reverting.contains(m));
        // The last local administrator who can log in with a password stays (the
        // lowest uid); with none such (a cloud image's key-only account), every
        // local one who may log in stays. Only the members from before lgp count
        // as being there before.
        let strict_before: Vec<(u32, String)> =
            original.iter().filter(|m| live.contains(m)).filter_map(|m| f.strict(sys, m).map(|uid| (uid, m.clone()))).collect();
        if !applying {
            // Only reverting lgp's own additions, back to the members from before:
            // fine while someone who may log in stays, or if nobody could before.
            if !remove.is_empty() && !now.iter().any(|m| f.loose(sys, m).is_some()) && original.iter().any(|m| f.loose(sys, m).is_some()) {
                let mut able: Vec<(bool, u32, String)> =
                    remove.iter().filter_map(|m| f.loose(sys, m).map(|uid| (f.strict(sys, m).is_none(), uid, m.clone()))).collect();
                able.sort();
                if let Some((_, _, keep)) = able.into_iter().next() {
                    remove.retain(|m| *m != keep);
                    done.kept.push(format!("{keep} (last local administrator who can log in)"));
                    rail_kept.push(keep);
                }
            }
        } else if let Some((_, keep)) = strict_before.iter().min() {
            if !now.iter().any(|m| f.strict(sys, m).is_some()) {
                let keep = keep.clone();
                remove.retain(|m| *m != keep);
                ctx.warnings.push(format!("group {group}: kept {keep}: last local administrator"));
                done.kept.push(format!("{keep} (last local administrator)"));
            }
        } else if !now.iter().any(|m| f.loose(sys, m).is_some()) {
            let keep: Vec<String> = remove.iter().filter(|m| f.loose(sys, m).is_some()).cloned().collect();
            if !keep.is_empty() {
                remove.retain(|m| !keep.contains(m));
                ctx.warnings.push(format!(
                    "group {group}: kept {}: no local administrator has a password lgp can see, so every local one who may log in stays",
                    keep.join(", ")
                ));
                done.kept.extend(keep.iter().map(|m| format!("{m} (local administrator)")));
            }
        }
        // Never left with no member and no sudo group. Reverting (only lgp's own
        // additions go: members, and groups of Restricted Groups' sudo part) may
        // empty it if it was empty before lgp changed it.
        fn humans(m: &[String]) -> usize {
            m.iter().filter(|m| m.as_str() != "root").count()
        }
        let sudo_count = |s: &AdminSudo| if is_admin && f.sudo_counts { s.effective().len() } else { 0 };
        let after_count = humans(&after(&remove)) + sudo_count(&sudo);
        let before_count = humans(&live) + sudo_count(&before);
        if after_count == 0 && before_count > 0 {
            let (was, now) = (before.effective(), sudo.effective());
            // Leaving the preferences' groups out is applying a policy; Restricted
            // Groups' own groups going is reverting.
            let sudo_applying = was.iter().any(|g| !now.contains(*g) && !before.restricted.contains(*g));
            let reverting_only = !applying && !sudo_applying;
            let empty_before = match &rec.before {
                Some(b) => humans(&b.members) == 0 && b.sudo.is_empty(),
                None => humans(&original) == 0,
            };
            if reverting_only && empty_before {
                // Back to the group as it was: empty.
            } else if reverting_only {
                // Kept for good: said once, recorded, not tried again.
                ctx.warnings.push(format!(
                    "group {group}: what Restricted Groups added stays: removing it would leave nobody with administrator rights; lgp no longer removes it"
                ));
                done.kept.extend(remove.drain(..).map(|m| format!("{m} (the administrators group is never emptied)")));
                if f.sudo_counts {
                    for g in before.restricted.iter().filter(|g| !sudo.restricted.contains(*g)) {
                        done.kept.push(format!("group {g}'s sudo rights (the administrators group is never emptied)"));
                        st.restricted.sudo_kept.push(g.clone());
                    }
                    sudo.restricted.extend(st.restricted.sudo_kept.iter().filter(|g| !sudo.restricted.contains(*g)).cloned().collect::<Vec<_>>());
                    sudo.restricted.sort();
                }
            } else {
                ctx.warnings
                    .push(format!("group {group}: refused to remove every member of the administrators group: nobody would be left with administrator rights"));
                done.kept.extend(remove.drain(..).map(|m| format!("{m} (the administrators group is never emptied)")));
                if f.sudo_counts {
                    sudo = before.clone();
                }
            }
        }
    }

    // A member lgp added that a rail keeps when reverting stays for good: it is
    // said once, and its removal is not tried again at every refresh.
    for m in &reverting {
        if !remove.contains(m) && !rail_kept.contains(m) {
            rail_kept.push(m.clone());
        }
    }
    let mut settled = false;
    for m in rail_kept {
        if let Some(e) = rec.added.iter().find(|e| e.name == m).cloned() {
            take(&mut rec.added, &m);
            rec.kept.push(e);
            settled = true;
            ctx.warnings.push(format!("group {group}: {m}, which lgp added, stays: a safety rail keeps it; lgp no longer removes it"));
        }
    }
    if settled {
        checkpoint(ctx, st, group, rec);
    }

    // Additions, then the sudo rights, then removals. A record grows before its
    // change and shrinks after it, saved each time: a crash loses no record.
    for m in &add {
        let restored = has(&rec.removed, m);
        // A member a preference item removed was there before lgp: not an addition.
        if !restored && !has(&rec.added, m) && !pref_removed.contains(m) {
            rec.added.push(Entry::new(sys, m, want.asked.get(m)));
            checkpoint(ctx, st, group, rec);
        }
        sys.exec_ok(Cmd::new("gpasswd").args(["-a", m, group]))?;
        ctx.changes.push(format!("added {m} to group {group} (Restricted Groups)"));
        done.added.push(m.clone());
        if restored {
            take(&mut rec.removed, m);
            checkpoint(ctx, st, group, rec);
        }
    }
    if is_admin {
        for s in &sudo.restricted {
            if !st.restricted.sudo.contains_key(s) {
                st.restricted.sudo.insert(s.clone(), want.asked.get(s).cloned().unwrap_or_default());
            }
        }
        if sudo != before {
            checkpoint(ctx, st, group, rec);
            if let Some(why) = write_admin_sudo(ctx, &sudo)? {
                bail!("{why}; no member was removed");
            }
            let (was, now) = (before.effective(), sudo.effective());
            for s in now.iter().filter(|s| !was.contains(*s)) {
                ctx.changes.push(format!("gave group {s} administrator rights (sudo, {ADMIN_SUDOERS}, Restricted Groups)"));
                done.sudo_added.push((*s).clone());
            }
            for s in was.iter().filter(|s| !now.contains(*s)) {
                ctx.changes.push(format!("took administrator rights (sudo) from group {s} (Restricted Groups)"));
                done.sudo_removed.push((*s).clone());
            }
        }
        st.restricted.sudo.retain(|s, _| sudo.restricted.contains(s));
    }
    for m in &remove {
        let ours = has(&rec.added, m);
        // A preference item's records say it added the member (its removal may be
        // pending): not a member from before, so it is never put back; the item's
        // records forget it too.
        let theirs = !ours && pref_added.contains(m);
        if !ours && !theirs && !has(&rec.removed, m) {
            rec.removed.push(Entry::new(sys, m, None));
            checkpoint(ctx, st, group, rec);
        }
        sys.exec_ok(Cmd::new("gpasswd").args(["-d", m, group]))?;
        ctx.changes.push(format!("removed {m} from group {group} (Restricted Groups)"));
        done.removed.push(m.clone());
        if ours {
            take(&mut rec.added, m);
        }
        if theirs {
            settle_preference_added(ctx.state, group, m)?;
        }
        if ours || theirs {
            checkpoint(ctx, st, group, rec);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
