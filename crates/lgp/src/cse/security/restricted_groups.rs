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
//! * **The administrators group never loses its last local member who can log
//!   in** (a local account from `UID_MIN` to `UID_MAX` with a login shell, not
//!   expired): lgp keeps one ("kept <user>: last local administrator"), so a
//!   domain outage cannot shut every administrator out. Domain users and groups
//!   do not count. Nor is it ever left with no member and no sudo group.
//! * A group with a member lgp cannot resolve now (offline, a SID the domain does
//!   not know, a name NSS does not find) is not changed at all.
//! * Additions are written first, then the sudo rights, then removals.
//!
//! **Revert**: every addition and removal is recorded; when a line no longer
//! applies, and on `lgp leave`, lgp puts back the members it removed and removes
//! the ones it added (not the ones that were there before), and takes its sudo
//! part out. Windows leaves Restricted Groups in place (tattooing); lgp does not.
//!
//! **With the Local Users and Groups preference**: Security Settings apply after
//! preferences, as on Windows. A group that a `__Members` line sets is Restricted
//! Groups' alone: preference items that change it are skipped as overridden
//! (and their removal waits), and in the administrators group the preference's
//! sudo groups that the list leaves out are taken out (and put back with the
//! rest). A member that a `__Memberof` line adds is never removed by a preference
//! item. So the two never undo each other at every refresh.

use super::{SecState, Templates, ID};
use crate::cse::gpp::local_users_groups::{
    admin_group, is_expired, local_group, local_user, login_defs, shadow_field, sudoers_reads_dropins, write_admin_sudo, AdminSudo, Member, PwEntry, Resolver,
    ADMINISTRATORS_SID, ADMIN_SUDOERS, USERS_SID,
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

/// What lgp did to one local group (`SecState::restricted`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Members lgp added that were not members before.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    /// Members lgp removed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// The GPO whose `__Members` line sets the members (the preference leaves the group alone).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// Members `__Memberof` lines add (the preference never removes them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub memberof: Vec<String>,
    /// The GPOs of the lines, for `lgp result` once they are gone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gpo: String,
}

impl GroupRecord {
    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.exact.is_none() && self.memberof.is_empty()
    }
}

/// Restricted Groups' part of the Security Settings state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RgState {
    /// By local group name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, GroupRecord>,
    /// Groups lgp took out of the preferences' part of `lgp-admins` (the
    /// administrators group set with `__Members`): put back when that ends.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sudo_removed: Vec<String>,
}

impl RgState {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.sudo_removed.is_empty()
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
}

/// What Restricted Groups sets at this refresh: the groups from the templates (or,
/// when they cannot be read, from the last refresh), the `__Memberof` members from
/// the last refresh. Nothing on `lgp leave`, where everything is reverted.
pub fn overrides(ctx: &CseCtx) -> Overrides {
    let mut o = Overrides::default();
    if ctx.target.leaving {
        return o;
    }
    let st: SecState = ctx.state.cse_get(ID);
    for (g, r) in &st.restricted.groups {
        if !r.memberof.is_empty() {
            o.keep.insert(g.clone(), r.memberof.iter().cloned().collect());
        }
    }
    let t = super::load(ctx);
    if t.hold.is_some() {
        o.exact = st.restricted.groups.iter().filter_map(|(g, r)| r.exact.clone().map(|gpo| (g.clone(), gpo))).collect();
        return o;
    }
    let computer = Resolver::new(ctx).computer;
    for l in lines(&t) {
        if l.form == Some(Form::Members) {
            if let Target::Local { name, .. } = target(ctx.sys, ctx.distro, &computer, &l.group) {
                o.exact.insert(name, l.gpo.clone());
            }
        }
    }
    o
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
            Ok(None) => return Who::Hold(format!("{raw}: the domain has no account with this SID")),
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
    /// Why the group is left as it is.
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

/// Reads the lines into what each local group should become; lines that change
/// nothing are reported in `items`.
fn wants(ctx: &mut CseCtx, t: &Templates, items: &mut Vec<ItemResult>) -> BTreeMap<String, Want> {
    let resolver = Resolver::new(ctx);
    let all = lines(t);
    let mut wants: BTreeMap<String, Want> = BTreeMap::new();
    let mut winners: BTreeMap<String, usize> = BTreeMap::new();
    let mut skip = |ctx: &mut CseCtx, l: &RgLine, why: String, warn: bool| {
        if warn {
            ctx.warnings.push(format!("{KIND} {:?} (GPO {}): {why}", l.key, l.gpo));
        }
        items.push(ItemResult { gpo: l.gpo.clone(), kind: KIND.into(), name: l.key.clone(), outcome: ItemOutcome::Skipped, detail: Some(why) });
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
                    match who {
                        Who::User(u) => {
                            w.adds.insert(u);
                        }
                        Who::Group(g) if admin => {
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
            match principal(ctx, &resolver, e) {
                Who::User(u) => {
                    users.insert(u);
                }
                Who::Group(g) if w.admin => {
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
    uid_min: u32,
    uid_max: u32,
    /// Sudo reads `/etc/sudoers.d`: the groups in `lgp-admins` are administrators.
    sudo_counts: bool,
}

impl Facts {
    /// A local account outside UID_MIN..UID_MAX (root included): never added or removed.
    fn system(&self, u: &PwEntry) -> bool {
        u.uid == 0 || u.uid < self.uid_min || u.uid > self.uid_max
    }

    /// A local account that can log in: not a system account, a login shell, not expired.
    fn can_log_in(&self, sys: &Sys, name: &str) -> Option<u32> {
        let u = local_user(sys, name)?;
        // An empty shell is /bin/sh.
        let no_shell = matches!(u.shell.rsplit('/').next(), Some("nologin" | "false"));
        (!self.system(&u) && !no_shell && !is_expired(&shadow_field(sys, name, 7))).then_some(u.uid)
    }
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

fn drop_from(v: &mut Vec<String>, s: &str) -> bool {
    let before = v.len();
    v.retain(|x| x != s);
    v.len() != before
}

/// Applies the Restricted Groups lines and reverts what no longer applies. Returns
/// the errors; one group failing does not stop the others.
pub fn apply(ctx: &mut CseCtx, t: &Templates, st: &mut SecState, items: &mut Vec<ItemResult>) -> Vec<String> {
    let sys = ctx.sys;
    let mut wants = wants(ctx, t, items);
    let facts = Facts {
        admin: admin_group(sys, ctx.distro),
        uid_min: login_defs(sys, "UID_MIN", 1000),
        uid_max: login_defs(sys, "UID_MAX", 60000),
        sudo_counts: sys.have("sudo") && sudoers_reads_dropins(sys),
    };
    let rg = &mut st.restricted;
    let mut names: BTreeSet<String> = wants.keys().chain(rg.groups.keys()).cloned().collect();
    if let Some(admin) = &facts.admin {
        if !AdminSudo::read(sys).restricted.is_empty() || !rg.sudo_removed.is_empty() {
            names.insert(admin.clone());
        }
    }
    let mut errors = Vec::new();
    for name in names {
        let want = wants.remove(&name).unwrap_or_default();
        let mut rec = rg.groups.remove(&name).unwrap_or_default();
        let was = rec.clone();
        let mut done = Done::default();
        let result = converge(ctx, &facts, &name, &want, &mut rec, &mut rg.sudo_removed, &mut done);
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
                let why = format!("left as it is: {}", want.hold.join("; "));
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
        if !rec.is_empty() {
            rg.groups.insert(name, rec);
        }
    }
    errors
}

/// Makes one group what `want` asks (nothing asked: what it was before lgp),
/// within the rails, recording every addition and removal in `rec`.
fn converge(ctx: &mut CseCtx, f: &Facts, group: &str, want: &Want, rec: &mut GroupRecord, sudo_removed: &mut Vec<String>, done: &mut Done) -> Result<()> {
    let sys = ctx.sys;
    rec.exact = want.exact.as_ref().map(|e| e.0.clone());
    rec.memberof = want.adds.iter().cloned().collect();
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
    if !want.hold.is_empty() {
        return Ok(());
    }
    let is_admin = f.admin.as_deref() == Some(group);
    let exact = want.exact.is_some();
    let live = g.members;
    let listed = want.listed();

    // Members lgp added that nothing asks for any more go; those it removed come
    // back unless the list still leaves them out; the list is added; with
    // `__Members` every other member goes.
    let mut add: Vec<String> = Vec::new();
    let mut remove: Vec<String> = Vec::new();
    for m in rec.added.clone() {
        if !listed.contains(&m) && live.contains(&m) {
            push_once(&mut remove, &m);
        } else if !live.contains(&m) && !listed.contains(&m) {
            drop_from(&mut rec.added, &m);
        }
    }
    for m in rec.removed.clone() {
        if live.contains(&m) {
            if !(exact && !listed.contains(&m)) {
                drop_from(&mut rec.removed, &m); // back already
            }
            continue;
        }
        if exact && !listed.contains(&m) {
            continue;
        }
        if nss_name(sys, "passwd", &m).is_some() {
            push_once(&mut add, &m);
        } else {
            ctx.warnings.push(format!("{m} was not added back to group {group}: the account no longer exists"));
            drop_from(&mut rec.removed, &m);
        }
    }
    for m in &listed {
        if !live.contains(m) {
            push_once(&mut add, m);
        }
    }
    if exact {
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
    // asked for; with `__Members` the preferences' groups it leaves out are taken out.
    let before = AdminSudo::read(sys);
    let mut sudo = before.clone();
    let mut new_removed = sudo_removed.clone();
    if is_admin {
        let groups = want.sudo_groups();
        sudo.restricted = groups.iter().cloned().collect();
        if exact {
            for s in before.prefs.iter().filter(|s| !groups.contains(*s)) {
                drop_from(&mut sudo.prefs, s);
                push_once(&mut new_removed, s);
            }
            for s in sudo_removed.iter().filter(|s| groups.contains(*s)) {
                // Listed again: back where the preference put it.
                push_once(&mut sudo.prefs, s);
                drop_from(&mut new_removed, s);
            }
        } else {
            for s in new_removed.drain(..) {
                push_once(&mut sudo.prefs, &s);
            }
        }
    }

    if is_admin {
        let after: Vec<&String> = live.iter().filter(|m| !remove.contains(m)).chain(add.iter()).collect();
        // The last local member who can log in stays.
        if !after.iter().any(|m| f.can_log_in(sys, m).is_some()) {
            let mut able: Vec<(u32, String)> = remove.iter().filter_map(|m| f.can_log_in(sys, m).map(|uid| (uid, m.clone()))).collect();
            able.sort();
            if let Some((_, keep)) = able.into_iter().next() {
                remove.retain(|m| *m != keep);
                ctx.warnings.push(format!("group {group}: kept {keep}: last local administrator"));
                done.kept.push(format!("{keep} (last local administrator)"));
            }
        }
        // Never left with no member and no sudo group.
        fn humans<'a>(m: impl Iterator<Item = &'a String>) -> usize {
            m.filter(|m| m.as_str() != "root").count()
        }
        let sudo_count = |s: &AdminSudo| if f.sudo_counts { s.all().len() } else { 0 };
        let after_count = humans(live.iter().filter(|m| !remove.contains(m)).chain(add.iter())) + sudo_count(&sudo);
        let before_count = humans(live.iter()) + sudo_count(&before);
        if after_count == 0 && before_count > 0 {
            ctx.warnings
                .push(format!("group {group}: refused to remove every member of the administrators group: nobody would be left with administrator rights"));
            done.kept.extend(remove.drain(..).map(|m| format!("{m} (the administrators group is never emptied)")));
            if f.sudo_counts {
                sudo = before.clone();
                new_removed = sudo_removed.clone();
            }
        }
    }

    // Additions, then the sudo rights, then removals.
    for m in &add {
        sys.exec_ok(Cmd::new("gpasswd").args(["-a", m, group]))?;
        ctx.changes.push(format!("added {m} to group {group} (Restricted Groups)"));
        if !drop_from(&mut rec.removed, m) {
            push_once(&mut rec.added, m);
        }
        done.added.push(m.clone());
    }
    if is_admin && sudo != before {
        if let Some(why) = write_admin_sudo(ctx, &sudo)? {
            bail!("{why}; no member was removed");
        }
        *sudo_removed = new_removed;
        for s in sudo.restricted.iter().filter(|s| !before.restricted.contains(s)) {
            ctx.changes.push(format!("gave group {s} administrator rights (sudo, {ADMIN_SUDOERS}, Restricted Groups)"));
            done.sudo_added.push(s.clone());
        }
        let now: BTreeSet<&String> = sudo.all();
        for s in before.all().into_iter().filter(|s| !now.contains(s)) {
            ctx.changes.push(format!("took administrator rights (sudo) from group {s} (Restricted Groups)"));
            done.sudo_removed.push(s.clone());
        }
    } else if is_admin {
        *sudo_removed = new_removed;
    }
    for m in &remove {
        sys.exec_ok(Cmd::new("gpasswd").args(["-d", m, group]))?;
        ctx.changes.push(format!("removed {m} from group {group} (Restricted Groups)"));
        if !drop_from(&mut rec.added, m) {
            push_once(&mut rec.removed, m);
        }
        done.removed.push(m.clone());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
