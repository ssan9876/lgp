//! Local Users and Groups preferences (Computer Configuration > Preferences >
//! Control Panel Settings > Local Users and Groups): `Machine/Preferences/Groups/Groups.xml`.
//! CSE `{17D89FEC-5C44-4972-B12D-241CAEF74509}`, GPMC tool extension
//! `{79F92669-4224-476c-9C5C-6EFB4D3BBDDF}`. Like every lgp CSE it reads the file
//! of each applied GPO; it does not look at `gPCMachineExtensionNames`.
//!
//! **User items** create a local user with `useradd` (password locked: a
//! `cpassword` in the GPO is ignored with a warning, see MS14-025), set the
//! full name and description (GECOS: `Full Name,,,,Description`), "Account is
//! disabled" (account expired with `chage -E 1`, which also stops SSH keys),
//! "Account expires" (`chage -E`; GPMC's date is the last valid day),
//! "Password never expires" (`chage -M -1`), rename (`usermod -l`) and delete
//! (`userdel`, home directory kept). Replace updates every field instead of
//! deleting and re-creating the account.
//!
//! **Group items** create (`groupadd`), rename (`groupmod -n`) and delete
//! (`groupdel`) a group and change its members (`gpasswd -a/-d`): local or
//! domain users by name, written the way NSS spells them. Linux groups cannot
//! contain groups, so a group added to the administrators group gets the
//! administrators' sudo rights in `/etc/sudoers.d/lgp-admins` instead (checked
//! with `visudo`); adding a group to any other group is skipped with a warning.
//! Replace sets the members to exactly the listed ones. Group descriptions have
//! no Linux counterpart and are ignored.
//!
//! **Built-in groups**: Administrators (S-1-5-32-544) is the distribution's
//! admin group (`sudo` on Debian and Ubuntu, `wheel` elsewhere), Users
//! (S-1-5-32-545) is `users`. Other built-in groups and accounts are skipped
//! with a warning.
//!
//! **Safety rails**: root and accounts outside UID_MIN..UID_MAX (login.defs)
//! are never changed, locked or deleted; root is never removed from a group;
//! a group that is some user's primary group, a system group (below GID_MIN)
//! and the admin and users groups are never deleted; members are added before
//! any are removed, and members that stay are never touched, so the admin group
//! is never without the members a refresh keeps or adds; and the admin group is
//! never emptied of every member and every sudo group. Membership changes are
//! batched over the refresh and written per group at the end. Every write is a
//! single `gpasswd`/`useradd`/`usermod`/`chage`/`groupmod` call (which lock and
//! rewrite the account files atomically) or an atomic sudoers file write.

use super::{process, Handler, ItemOutcome, ItemResult, PrefItem};
use crate::cse::groups::nss_name;
use crate::cse::{header, sudo, Cse, CseCtx, Outcome};
use crate::distro::{Distro, Family};
use crate::sys::{write_atomic, Cmd, Sys};
use anyhow::{anyhow, bail, Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::targeting::strip_domain;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const USER_CLSID: &str = "{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}";
pub const GROUP_CLSID: &str = "{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}";
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const USERS_SID: &str = "S-1-5-32-545";
/// Sudo rights of the groups added to the administrators group.
pub const ADMIN_SUDOERS: &str = "/etc/sudoers.d/lgp-admins";
const FILE: &str = "Groups/Groups.xml";

/// What a removePolicy item changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// The account's current name.
    pub name: String,
    /// lgp created it: removing the item deletes it.
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub uid: Option<u32>,
    /// Values from before lgp first changed them (`None`: not changed).
    #[serde(default)]
    pub renamed_from: Option<String>,
    #[serde(default)]
    pub gecos: Option<String>,
    /// `/etc/shadow` account expiry, days since 1970 (`""`: never).
    #[serde(default)]
    pub expire: Option<String>,
    /// `/etc/shadow` maximum password age (`""`: none).
    #[serde(default)]
    pub max_days: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    /// The group's current name.
    pub name: String,
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub renamed_from: Option<String>,
    /// Members this item added that were not members before.
    #[serde(default)]
    pub added: Vec<String>,
    /// Members this item removed.
    #[serde(default)]
    pub removed: Vec<String>,
    /// Groups given the administrators' sudo rights, and taken away.
    #[serde(default)]
    pub sudo_added: Vec<String>,
    #[serde(default)]
    pub sudo_removed: Vec<String>,
}

pub struct LocalUsersGroups;

impl Cse for LocalUsersGroups {
    fn id(&self) -> &'static str {
        "gpp-groups"
    }
    fn name(&self) -> &'static str {
        "Local Users and Groups"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut handler = Lug::new(ctx);
        process(ctx, Scope::Machine, FILE, &mut handler)
    }
}

/// User Configuration > Preferences > Local Users and Groups: read and
/// reported, not applied yet.
pub struct LocalUsersGroupsUser;

impl Cse for LocalUsersGroupsUser {
    fn id(&self) -> &'static str {
        "gpp-groups-user"
    }
    fn name(&self) -> &'static str {
        "Local Users and Groups (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let (items, _) = super::load(ctx, Scope::User, FILE);
        if items.is_empty() {
            return Ok(Outcome::NotApplicable("no preference items".into()));
        }
        ctx.warnings.push(format!("{} user-scope Local Users and Groups item(s) not applied: not supported yet", items.len()));
        for pi in items {
            ctx.items.push(ItemResult {
                gpo: pi.gpo_name,
                kind: kind(&pi.item.tag, &pi.item.clsid),
                name: pi.item.name,
                outcome: ItemOutcome::Skipped,
                detail: Some("user-scope Local Users and Groups is not supported yet".into()),
            });
        }
        Ok(Outcome::NotApplicable("user-scope items are not supported yet".into()))
    }
}

/// `User` or `Group`, by element name or class id.
fn item_type(tag: &str, clsid: &str) -> Option<&'static str> {
    if tag == "User" || clsid.eq_ignore_ascii_case(USER_CLSID) {
        Some("User")
    } else if tag == "Group" || clsid.eq_ignore_ascii_case(GROUP_CLSID) {
        Some("Group")
    } else {
        None
    }
}

fn kind(tag: &str, clsid: &str) -> String {
    match item_type(tag, clsid) {
        Some("User") => "Local user".into(),
        Some(_) => "Local group".into(),
        None => tag.to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PwEntry {
    name: String,
    uid: u32,
    gid: u32,
    gecos: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

fn passwd(sys: &Sys) -> Vec<PwEntry> {
    let text = sys.read_string_opt("/etc/passwd").ok().flatten().unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7).then(|| Some(PwEntry { name: f[0].to_owned(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, gecos: f[4].to_owned() }))?
        })
        .collect()
}

fn groups(sys: &Sys) -> Vec<GrEntry> {
    let text = sys.read_string_opt("/etc/group").ok().flatten().unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 4).then(|| {
                Some(GrEntry {
                    name: f[0].to_owned(),
                    gid: f[2].parse().ok()?,
                    members: f[3].split(',').map(str::trim).filter(|m| !m.is_empty()).map(str::to_owned).collect(),
                })
            })?
        })
        .collect()
}

fn local_user(sys: &Sys, name: &str) -> Option<PwEntry> {
    passwd(sys).into_iter().find(|u| u.name == name)
}

fn local_group(sys: &Sys, name: &str) -> Option<GrEntry> {
    groups(sys).into_iter().find(|g| g.name == name)
}

/// Field `index` (0-based) of the user's `/etc/shadow` line.
fn shadow_field(sys: &Sys, name: &str, index: usize) -> String {
    let text = sys.read_string_opt("/etc/shadow").ok().flatten().unwrap_or_default();
    text.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name).and_then(|f| f.get(index).map(|v| v.trim().to_owned())).unwrap_or_default()
}

/// A numeric setting from `/etc/login.defs`.
fn login_defs(sys: &Sys, key: &str, default: u32) -> u32 {
    let text = sys.read_string_opt("/etc/login.defs").ok().flatten().unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some(key)).then(|| w.next().and_then(|v| v.parse().ok()))?
        })
        .next_back()
        .unwrap_or(default)
}

/// A name `useradd`/`groupadd` accept on every distribution.
fn valid_account(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name != "."
        && name != ".."
        && !name.chars().all(|c| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A name NSS returned that can go into `/etc/group` (SSSD names may have `@` or spaces).
fn valid_member(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && !name.chars().any(|c| c == ':' || c == ',' || c.is_control())
}

/// The distribution's administrators group, if it exists.
pub fn admin_group(sys: &Sys, distro: &Distro) -> Option<String> {
    let preferred: &[&str] = match distro.family {
        Family::Debian => &["sudo", "admin", "wheel"],
        _ => &["wheel", "sudo"],
    };
    preferred.iter().find(|g| local_group(sys, g).is_some()).map(|g| g.to_string())
}

/// The Linux group a Windows local group stands for: Administrators and Users by
/// SID (or built-in name), otherwise the group's own name.
pub fn linux_group_for(sys: &Sys, distro: &Distro, sid: &str, name: &str) -> Option<String> {
    let base = strip_domain(name).trim();
    let base = base.strip_suffix("(built-in)").map(str::trim).unwrap_or(base);
    match sid.trim() {
        ADMINISTRATORS_SID => admin_group(sys, distro),
        USERS_SID => Some("users".into()),
        _ if base.eq_ignore_ascii_case("Administrators") => admin_group(sys, distro),
        _ if base.eq_ignore_ascii_case("Users") => Some("users".into()),
        _ => valid_account(base).then(|| base.to_owned()),
    }
}

/// Sudo rights file: groups listed one per line as `%name ALL=(ALL:ALL) ALL`.
fn read_sudo_groups(sys: &Sys) -> Vec<String> {
    let text = sys.read_string_opt(ADMIN_SUDOERS).ok().flatten().unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix('%') else { continue };
        let mut name = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => name.extend(chars.next()),
                c if c.is_whitespace() => break,
                c => name.push(c),
            }
        }
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

fn sudo_file(groups: &[String]) -> String {
    let mut s = header("#", "groups added to the administrators group by Group Policy Preferences (Local Users and Groups)");
    s.push_str("# Linux groups cannot contain groups, so each of these gets the administrators' sudo rights.\n");
    for g in groups {
        s.push_str(&format!("%{} ALL=(ALL:ALL) ALL\n", sudo::escape(g)));
    }
    s
}

/// Members of one group, changed in memory during the refresh and written at the end.
#[derive(Debug, Default)]
struct Plan {
    original: Vec<String>,
    current: Vec<String>,
    keys: Vec<String>,
}

/// The groups with the administrators' sudo rights, same idea.
#[derive(Debug, Default)]
struct SudoPlan {
    original: Vec<String>,
    current: Vec<String>,
    keys: Vec<String>,
}

enum Member {
    User(String),
    Group(String),
    Unknown(String),
}

struct Lug {
    admin: Option<String>,
    uid_min: u32,
    uid_max: u32,
    gid_min: u32,
    gid_max: u32,
    computer: String,
    domain: String,
    plans: BTreeMap<String, Plan>,
    sudo: Option<SudoPlan>,
}

impl Lug {
    fn new(ctx: &CseCtx) -> Self {
        let sys = ctx.sys;
        Lug {
            admin: admin_group(sys, ctx.distro),
            uid_min: login_defs(sys, "UID_MIN", 1000),
            uid_max: login_defs(sys, "UID_MAX", 60000),
            gid_min: login_defs(sys, "GID_MIN", 1000),
            gid_max: login_defs(sys, "GID_MAX", 60000),
            computer: ctx.cfg.map(|c| c.computer_account.trim_end_matches('$').to_owned()).unwrap_or_default(),
            domain: ctx.cfg.map(|c| c.domain.clone()).unwrap_or_default(),
            plans: BTreeMap::new(),
            sudo: None,
        }
    }

    fn is_admin(&self, group: &str) -> bool {
        self.admin.as_deref() == Some(group)
    }

    /// Why this local account must not be changed, if so.
    fn protected_user(&self, u: &PwEntry) -> Option<String> {
        if u.uid == 0 || u.name == "root" {
            return Some(format!("{} is the superuser and is never changed", u.name));
        }
        if u.uid < self.uid_min || u.uid > self.uid_max {
            return Some(format!("{} is a system account (uid {} is outside UID_MIN..UID_MAX {}..{})", u.name, u.uid, self.uid_min, self.uid_max));
        }
        None
    }

    fn plan(&mut self, sys: &Sys, group: &str, key: &str) -> &mut Plan {
        let plan = self.plans.entry(group.to_owned()).or_insert_with(|| {
            let members = local_group(sys, group).map(|g| g.members).unwrap_or_default();
            Plan { original: members.clone(), current: members, keys: Vec::new() }
        });
        if !plan.keys.iter().any(|k| k == key) {
            plan.keys.push(key.to_owned());
        }
        plan
    }

    fn sudo_plan(&mut self, sys: &Sys, key: &str) -> &mut SudoPlan {
        let plan = self.sudo.get_or_insert_with(|| {
            let groups = read_sudo_groups(sys);
            SudoPlan { original: groups.clone(), current: groups, keys: Vec::new() }
        });
        if !plan.keys.iter().any(|k| k == key) {
            plan.keys.push(key.to_owned());
        }
        plan
    }

    fn add_member(&mut self, sys: &Sys, group: &str, member: &str, key: &str, rec: Option<&mut GroupRecord>) {
        let plan = self.plan(sys, group, key);
        if plan.current.iter().any(|m| m == member) {
            return;
        }
        plan.current.push(member.to_owned());
        if let Some(r) = rec {
            if let Some(i) = r.removed.iter().position(|m| m == member) {
                r.removed.remove(i);
            } else if !r.added.iter().any(|m| m == member) {
                r.added.push(member.to_owned());
            }
        }
    }

    fn remove_member(&mut self, ctx: &mut CseCtx, group: &str, member: &str, key: &str, rec: Option<&mut GroupRecord>) {
        if member == "root" {
            ctx.warnings.push(format!("root is never removed from group {group}"));
            return;
        }
        let plan = self.plan(ctx.sys, group, key);
        let Some(i) = plan.current.iter().position(|m| m == member) else { return };
        plan.current.remove(i);
        if let Some(r) = rec {
            if let Some(i) = r.added.iter().position(|m| m == member) {
                r.added.remove(i);
            } else if !r.removed.iter().any(|m| m == member) {
                r.removed.push(member.to_owned());
            }
        }
    }

    fn add_sudo(&mut self, sys: &Sys, group: &str, key: &str, rec: Option<&mut GroupRecord>) {
        let plan = self.sudo_plan(sys, key);
        if plan.current.iter().any(|g| g == group) {
            return;
        }
        plan.current.push(group.to_owned());
        if let Some(r) = rec {
            if let Some(i) = r.sudo_removed.iter().position(|g| g == group) {
                r.sudo_removed.remove(i);
            } else if !r.sudo_added.iter().any(|g| g == group) {
                r.sudo_added.push(group.to_owned());
            }
        }
    }

    fn remove_sudo(&mut self, sys: &Sys, group: &str, key: &str, rec: Option<&mut GroupRecord>) {
        let plan = self.sudo_plan(sys, key);
        let Some(i) = plan.current.iter().position(|g| g == group) else { return };
        plan.current.remove(i);
        if let Some(r) = rec {
            if let Some(i) = r.sudo_added.iter().position(|g| g == group) {
                r.sudo_added.remove(i);
            } else if !r.sudo_removed.iter().any(|g| g == group) {
                r.sudo_removed.push(group.to_owned());
            }
        }
    }

    /// Resolves a `<Member name="CORP\jdoe" sid="...">` to the name NSS reports.
    fn resolve_member(&self, sys: &Sys, name: &str, sid: &str) -> Member {
        if !sid.is_empty() && !sid.starts_with("S-1-5-21-") {
            return Member::Unknown(format!("built-in or well-known principal {sid} has no Linux counterpart"));
        }
        if name.is_empty() {
            return Member::Unknown("the member has no name (lgp resolves members by name)".into());
        }
        let (domain, sam) = match name.rsplit_once('\\') {
            Some((d, s)) => (Some(d), s),
            None => (None, name),
        };
        let local = domain.is_none_or(|d| d.eq_ignore_ascii_case(&self.computer));
        // A domain member is looked up qualified first: unqualified, a local account
        // of the same name would win.
        let mut candidates = vec![name.to_owned()];
        if !local && !self.domain.is_empty() {
            candidates.push(format!("{sam}@{}", self.domain));
        }
        candidates.push(sam.to_owned());
        candidates.dedup();
        for db in ["passwd", "group"] {
            for c in &candidates {
                let Some(found) = nss_name(sys, db, c) else { continue };
                let is_local = if db == "passwd" { local_user(sys, &found).is_some() } else { local_group(sys, &found).is_some() };
                if !local && is_local {
                    return Member::Unknown(format!("NSS returns the local account {found:?} for it, not the domain one"));
                }
                if !valid_member(&found) {
                    return Member::Unknown(format!("NSS name {found:?} cannot be written to /etc/group"));
                }
                return if db == "passwd" { Member::User(found) } else { Member::Group(found) };
            }
        }
        Member::Unknown("not found by NSS (getent)".into())
    }

    fn group_target(&self, item: &Item) -> Result<std::result::Result<(String, bool), String>> {
        let sid = item.prop("groupSid").trim();
        let raw = if item.prop("groupName").trim().is_empty() { item.name.trim() } else { item.prop("groupName").trim() };
        match sid {
            ADMINISTRATORS_SID => {
                return Ok(Ok((self.admin.clone().ok_or_else(|| anyhow!("this computer has no administrators group (sudo or wheel)"))?, true)));
            }
            USERS_SID => return Ok(Ok(("users".into(), true))),
            s if !s.is_empty() && !s.starts_with("S-1-5-21-") => {
                return Ok(Err(format!("built-in group {raw} ({s}) has no Linux counterpart")));
            }
            _ => {}
        }
        if raw.ends_with("(built-in)") {
            return Ok(Err(format!("built-in group {raw} has no Linux counterpart")));
        }
        let name = strip_domain(raw).trim();
        if !valid_account(name) {
            bail!("{raw:?} is not a valid Linux group name (letters, digits, '.', '_' and '-', at most 32)");
        }
        Ok(Ok((name.to_owned(), false)))
    }

    /// Deletes a local group unless a rail forbids it (returned as `Some(why)`).
    fn delete_group(&mut self, ctx: &mut CseCtx, name: &str, expected_gid: Option<u32>) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(g) = local_group(sys, name) else {
            return Ok(nss_name(sys, "group", name).map(|_| format!("{name} is not a local group")));
        };
        if self.is_admin(name) || name == "users" || name == "root" || g.gid == 0 {
            return Ok(Some(format!("{name} is never deleted")));
        }
        if g.gid < self.gid_min || g.gid > self.gid_max {
            return Ok(Some(format!("{name} is a system group (gid {} is outside GID_MIN..GID_MAX {}..{})", g.gid, self.gid_min, self.gid_max)));
        }
        if let Some(u) = passwd(sys).into_iter().find(|u| u.gid == g.gid) {
            return Ok(Some(format!("{name} is the primary group of user {}", u.name)));
        }
        if expected_gid.is_some_and(|gid| gid != g.gid) {
            return Ok(Some(format!("{name} has another gid than the group lgp created")));
        }
        self.plans.remove(name);
        sys.exec_ok(Cmd::new("groupdel").args(["--", name]))?;
        ctx.changes.push(format!("deleted group {name}"));
        Ok(None)
    }

    /// Deletes a local user unless a rail forbids it (returned as `Some(why)`).
    fn delete_user(&mut self, ctx: &mut CseCtx, name: &str, expected_uid: Option<u32>) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(u) = local_user(sys, name) else {
            return Ok(nss_name(sys, "passwd", name).map(|_| format!("{name} is not a local account")));
        };
        if let Some(why) = self.protected_user(&u) {
            return Ok(Some(why));
        }
        if expected_uid.is_some_and(|uid| uid != u.uid) {
            return Ok(Some(format!("{name} has another uid than the account lgp created")));
        }
        sys.exec_ok(Cmd::new("userdel").args(["--", name]))?;
        ctx.changes.push(format!("deleted local user {name} (home directory kept)"));
        Ok(None)
    }

    fn rename_group(&mut self, ctx: &mut CseCtx, from: &str, to: &str) -> Result<()> {
        self.flush_group(ctx, from)?;
        ctx.sys.exec_ok(Cmd::new("groupmod").args(["-n", to, "--", from]))?;
        ctx.changes.push(format!("renamed group {from} to {to}"));
        Ok(())
    }

    fn apply_group(&mut self, ctx: &mut CseCtx, pi: &PrefItem, rec: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        let sys = ctx.sys;
        let (mut name, builtin) = match self.group_target(item)? {
            Ok(t) => t,
            Err(skip) => return Ok(Some(skip)),
        };
        let new_name = item.prop("newName").trim().to_owned();
        if item.action == Action::Delete {
            if builtin {
                return Ok(Some(format!("refused: {name} stands for a Windows built-in group and is never deleted")));
            }
            return Ok(self.delete_group(ctx, &name, None)?.map(|why| format!("refused to delete group {name}: {why}")));
        }
        if local_group(sys, &name).is_none() && !new_name.is_empty() && local_group(sys, &new_name).is_some() {
            name = new_name.clone(); // renamed by an earlier refresh
        }
        if local_group(sys, &name).is_none() {
            if builtin {
                bail!("group {name} does not exist on this computer");
            }
            if nss_name(sys, "group", &name).is_some() {
                return Ok(Some(format!("{name} is a domain group; Local Users and Groups manages local groups only")));
            }
            sys.exec_ok(Cmd::new("groupadd").args(["--", &name]))?;
            ctx.changes.push(format!("created group {name}"));
            rec.group = Some(GroupRecord { name: name.clone(), created: true, gid: local_group(sys, &name).map(|g| g.gid), ..Default::default() });
        } else if item.action == Action::Create {
            return Ok(None); // Create leaves an existing group alone.
        }
        let mut g = rec.group.take().unwrap_or_default();
        g.name = name.clone();
        let result = self.change_group(ctx, pi, &mut name, builtin, &new_name, &mut g);
        rec.group = Some(g);
        result
    }

    fn change_group(
        &mut self,
        ctx: &mut CseCtx,
        pi: &PrefItem,
        name: &mut String,
        builtin: bool,
        new_name: &str,
        g: &mut GroupRecord,
    ) -> Result<Option<String>> {
        let item = &pi.item;
        let sys = ctx.sys;
        let key = pi.key.as_str();
        if !new_name.is_empty() && new_name != name.as_str() {
            if builtin {
                ctx.warnings.push(format!("group {name} stands for a Windows built-in group; it is not renamed to {new_name}"));
            } else {
                if !valid_account(new_name) {
                    bail!("{new_name:?} is not a valid Linux group name");
                }
                if local_group(sys, new_name).is_some() || nss_name(sys, "group", new_name).is_some() {
                    bail!("cannot rename group {name} to {new_name}: that group exists");
                }
                self.rename_group(ctx, name, new_name)?;
                if !g.created && g.renamed_from.is_none() {
                    g.renamed_from = Some(name.clone());
                }
                *name = new_name.to_owned();
                g.name = name.clone();
            }
        }
        let is_admin = self.is_admin(name);
        let replace = item.action == Action::Replace;
        self.plan(sys, name, key);
        if replace || item.prop_bool("deleteAllUsers") {
            let current = self.plans[name.as_str()].current.clone();
            for m in current {
                self.remove_member(ctx, name, &m, key, Some(&mut *g));
            }
        }
        if is_admin && (replace || item.prop_bool("deleteAllGroups")) {
            for s in self.sudo_plan(sys, key).current.clone() {
                self.remove_sudo(sys, &s, key, Some(&mut *g));
            }
        }
        let mut errors = Vec::new();
        let members = item.properties.child("Members").map(|m| m.children_named("Member").cloned().collect::<Vec<_>>()).unwrap_or_default();
        for m in members {
            let shown = m.attr("name").filter(|n| !n.is_empty()).or(m.attr("sid")).unwrap_or("?").to_owned();
            let add = !m.attr("action").unwrap_or("ADD").trim().eq_ignore_ascii_case("REMOVE");
            match self.resolve_member(sys, m.attr("name").unwrap_or("").trim(), m.attr("sid").unwrap_or("").trim()) {
                Member::User(u) if add => self.add_member(sys, name, &u, key, Some(&mut *g)),
                Member::User(u) => self.remove_member(ctx, name, &u, key, Some(&mut *g)),
                Member::Group(grp) if is_admin && add => self.add_sudo(sys, &grp, key, Some(&mut *g)),
                Member::Group(grp) if is_admin => self.remove_sudo(sys, &grp, key, Some(&mut *g)),
                Member::Group(grp) => {
                    ctx.warnings.push(format!("group {name}: {shown} ({grp}) is a group, and Linux groups cannot contain groups; skipped"));
                }
                Member::Unknown(why) if add => errors.push(format!("{shown} not added: {why}")),
                Member::Unknown(why) => {
                    // Removal needs no lookup: drop the names it can be written as.
                    let sam = strip_domain(&shown).to_owned();
                    let forms = [sam.clone(), format!("{sam}@{}", self.domain)];
                    let current = self.plans[name.as_str()].current.clone();
                    let hits: Vec<String> = current.into_iter().filter(|c| forms.iter().any(|f| f.eq_ignore_ascii_case(c))).collect();
                    if hits.is_empty() {
                        log::debug!("group {name}: {shown} not removed ({why}): not a member");
                    }
                    for h in hits {
                        self.remove_member(ctx, name, &h, key, Some(&mut *g));
                    }
                }
            }
        }
        if !item.prop("description").trim().is_empty() {
            log::debug!("group {name}: the description is ignored (Linux groups have none)");
        }
        if errors.is_empty() {
            Ok(None)
        } else {
            bail!("group {name}: {}", errors.join("; "))
        }
    }

    /// Writes one group's membership: additions first, then removals.
    fn write_members(&self, ctx: &mut CseCtx, group: &str, plan: &Plan, add: bool, remove: bool) -> Result<()> {
        let sys = ctx.sys;
        if add {
            for m in plan.current.iter().filter(|m| !plan.original.contains(m)) {
                sys.exec_ok(Cmd::new("gpasswd").args(["-a", m, group]))?;
                ctx.changes.push(format!("added {m} to group {group}"));
            }
        }
        if remove {
            for m in plan.original.iter().filter(|m| !plan.current.contains(m) && m.as_str() != "root") {
                sys.exec_ok(Cmd::new("gpasswd").args(["-d", m, group]))?;
                ctx.changes.push(format!("removed {m} from group {group}"));
            }
        }
        Ok(())
    }

    fn flush_group(&mut self, ctx: &mut CseCtx, group: &str) -> Result<()> {
        match self.plans.remove(group) {
            Some(plan) => self.write_members(ctx, group, &plan, true, true),
            None => Ok(()),
        }
    }

    fn write_sudo(&self, ctx: &mut CseCtx, plan: &SudoPlan) -> Result<()> {
        if plan.current == plan.original {
            return Ok(());
        }
        let sys = ctx.sys;
        if !plan.current.is_empty() && !sys.have("sudo") {
            bail!("sudo is not installed, so groups cannot be given administrator rights");
        }
        let previous = sys.read_opt(ADMIN_SUDOERS)?;
        if plan.current.is_empty() {
            sys.remove_file(ADMIN_SUDOERS)?;
        } else if !sys.dry_run {
            let path = sys.path(ADMIN_SUDOERS);
            write_atomic(&path, sudo_file(&plan.current).as_bytes(), 0o440)?;
            if sys.have("visudo") {
                let out = sys.query(Cmd::new("visudo").args(["-c", "-q", "-f", &path.display().to_string()]))?;
                if !out.ok() {
                    match &previous {
                        Some(old) => write_atomic(&path, old, 0o440)?,
                        None => std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?,
                    }
                    bail!("visudo rejected {ADMIN_SUDOERS}, kept the previous one: {}", out.error_text());
                }
            }
            let sudoers = sys.read_string_opt("/etc/sudoers")?.unwrap_or_default();
            if !sudoers.lines().any(|l| l.contains("includedir /etc/sudoers.d")) {
                ctx.warnings.push(format!("/etc/sudoers has no `@includedir /etc/sudoers.d`, so sudo ignores {ADMIN_SUDOERS}"));
            }
        }
        for gname in plan.current.iter().filter(|g| !plan.original.contains(g)) {
            ctx.changes.push(format!("gave group {gname} administrator rights (sudo, {ADMIN_SUDOERS})"));
        }
        for gname in plan.original.iter().filter(|g| !plan.current.contains(g)) {
            ctx.changes.push(format!("took administrator rights (sudo) from group {gname}"));
        }
        Ok(())
    }

    fn user_target(&self, item: &Item) -> Result<std::result::Result<String, String>> {
        let raw = if item.prop("userName").trim().is_empty() { item.name.trim() } else { item.prop("userName").trim() };
        if !item.prop("subAuthority").trim().is_empty() || raw.ends_with("(built-in)") {
            return Ok(Err(format!("built-in Windows account {raw} has no Linux counterpart")));
        }
        let name = strip_domain(raw).trim();
        if !valid_account(name) {
            bail!("{raw:?} is not a valid Linux user name (letters, digits, '.', '_' and '-', at most 32)");
        }
        Ok(Ok(name.to_owned()))
    }

    fn apply_user(&mut self, ctx: &mut CseCtx, pi: &PrefItem, rec: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        let sys = ctx.sys;
        let mut name = match self.user_target(item)? {
            Ok(n) => n,
            Err(skip) => return Ok(Some(skip)),
        };
        if !item.prop("cpassword").is_empty() {
            ctx.warnings.push(format!(
                "user {name}: the password in the GPO is ignored: Group Policy Preferences passwords can be decrypted by every domain user (MS14-025)"
            ));
        }
        for (attr, what) in [("changeLogon", "User must change password at next logon"), ("noChange", "User cannot change password")] {
            if item.prop_bool(attr) {
                ctx.warnings.push(format!("user {name}: \"{what}\" is not supported yet; ignored"));
            }
        }
        let new_name = item.prop("newName").trim().to_owned();
        if item.action == Action::Delete {
            return Ok(self.delete_user(ctx, &name, None)?.map(|why| format!("refused to delete user {name}: {why}")));
        }
        let mut entry = local_user(sys, &name);
        if entry.is_none() && !new_name.is_empty() {
            if let Some(e) = local_user(sys, &new_name) {
                name = new_name.clone(); // renamed by an earlier refresh
                entry = Some(e);
            }
        }
        let expire = expire_days(item)?;
        let Some(entry) = entry else {
            if nss_name(sys, "passwd", &name).is_some() {
                return Ok(Some(format!("{name} is a domain account; Local Users and Groups manages local accounts only")));
            }
            let create_as = if new_name.is_empty() { name.clone() } else { new_name.clone() };
            if !valid_account(&create_as) {
                bail!("{create_as:?} is not a valid Linux user name");
            }
            let mut cmd = Cmd::new("useradd");
            if let Some(gecos) = gecos(item, "", true).filter(|g| !g.is_empty()) {
                cmd = cmd.args(["-c", &gecos]);
            }
            if !expire.is_empty() {
                cmd = cmd.args(["-e", &expire]);
            }
            sys.exec_ok(cmd.args(["--", &create_as]))?;
            ctx.changes.push(format!("created local user {create_as} (password locked)"));
            rec.user = Some(UserRecord { name: create_as.clone(), created: true, uid: local_user(sys, &create_as).map(|u| u.uid), ..Default::default() });
            if item.prop_bool("neverExpires") {
                sys.exec_ok(Cmd::new("chage").args(["-M", "-1", &create_as]))?;
            }
            return Ok(None);
        };
        if let Some(why) = self.protected_user(&entry) {
            return Ok(Some(format!("refused: {why}")));
        }
        if item.action == Action::Create {
            return Ok(None); // Create leaves an existing account alone.
        }
        let r = rec.user.get_or_insert_with(|| UserRecord { name: name.clone(), ..Default::default() });
        r.name = name.clone();
        if let Some(want) = gecos(item, &entry.gecos, item.action == Action::Replace) {
            if want != entry.gecos {
                if !r.created && r.gecos.is_none() {
                    r.gecos = Some(entry.gecos.clone());
                }
                sys.exec_ok(Cmd::new("usermod").args(["-c", &want, "--", &name]))?;
                ctx.changes.push(format!("set the full name and description of user {name}"));
            }
        }
        let current = shadow_field(sys, &name, 7);
        if current != expire {
            if !r.created && r.expire.is_none() {
                r.expire = Some(current);
            }
            sys.exec_ok(Cmd::new("chage").args(["-E", if expire.is_empty() { "-1" } else { &expire }, &name]))?;
            ctx.changes.push(match expire.as_str() {
                "1" => format!("disabled user {name} (account expired)"),
                "" => format!("user {name}: account never expires"),
                _ => format!("user {name}: account expires after day {expire} since 1970"),
            });
        }
        let max = shadow_field(sys, &name, 4);
        if item.prop_bool("neverExpires") && !(max.is_empty() || max == "-1" || max == "99999") {
            if !r.created && r.max_days.is_none() {
                r.max_days = Some(max);
            }
            sys.exec_ok(Cmd::new("chage").args(["-M", "-1", &name]))?;
            ctx.changes.push(format!("user {name}: password never expires"));
        }
        if !new_name.is_empty() && new_name != name {
            if !valid_account(&new_name) {
                bail!("{new_name:?} is not a valid Linux user name");
            }
            if local_user(sys, &new_name).is_some() || nss_name(sys, "passwd", &new_name).is_some() {
                bail!("cannot rename user {name} to {new_name}: that account exists");
            }
            sys.exec_ok(Cmd::new("usermod").args(["-l", &new_name, "--", &name]))?;
            ctx.changes.push(format!("renamed user {name} to {new_name} (home directory and group unchanged)"));
            if !r.created && r.renamed_from.is_none() {
                r.renamed_from = Some(name.clone());
            }
            r.name = new_name;
        }
        Ok(None)
    }

    fn revert_user(&mut self, ctx: &mut CseCtx, r: &UserRecord) -> Result<()> {
        let sys = ctx.sys;
        if r.created {
            if let Some(why) = self.delete_user(ctx, &r.name, r.uid)? {
                ctx.warnings.push(format!("local user {} was not deleted: {why}; lgp no longer manages it", r.name));
            }
            return Ok(());
        }
        let Some(entry) = local_user(sys, &r.name) else { return Ok(()) };
        if let Some(why) = self.protected_user(&entry) {
            ctx.warnings.push(format!("user {} was not restored: {why}", r.name));
            return Ok(());
        }
        if let Some(gecos) = &r.gecos {
            sys.exec_ok(Cmd::new("usermod").args(["-c", gecos, "--", &r.name]))?;
        }
        if let Some(e) = &r.expire {
            sys.exec_ok(Cmd::new("chage").args(["-E", if e.is_empty() { "-1" } else { e }, &r.name]))?;
        }
        if let Some(m) = &r.max_days {
            sys.exec_ok(Cmd::new("chage").args(["-M", if m.is_empty() { "-1" } else { m }, &r.name]))?;
        }
        if let Some(old) = &r.renamed_from {
            if local_user(sys, old).is_none() {
                sys.exec_ok(Cmd::new("usermod").args(["-l", old, "--", &r.name]))?;
            } else {
                ctx.warnings.push(format!("user {} was not renamed back to {old}: that account exists", r.name));
            }
        }
        ctx.changes.push(format!("restored user {}", r.renamed_from.as_ref().unwrap_or(&r.name)));
        Ok(())
    }

    fn revert_group(&mut self, ctx: &mut CseCtx, key: &str, g: &GroupRecord) -> Result<()> {
        let sys = ctx.sys;
        if g.created {
            if let Some(why) = self.delete_group(ctx, &g.name, g.gid)? {
                ctx.warnings.push(format!("group {} was not deleted: {why}; lgp no longer manages it", g.name));
            }
            return Ok(());
        }
        if local_group(sys, &g.name).is_none() {
            return Ok(());
        }
        for m in &g.added {
            self.remove_member(ctx, &g.name, m, key, None);
        }
        for m in &g.removed {
            if nss_name(sys, "passwd", m).is_some() {
                self.add_member(sys, &g.name, m, key, None);
            } else {
                ctx.warnings.push(format!("{m} was not added back to group {}: the account no longer exists", g.name));
            }
        }
        if self.is_admin(&g.name) {
            for s in &g.sudo_added {
                self.remove_sudo(sys, s, key, None);
            }
            for s in &g.sudo_removed {
                self.add_sudo(sys, s, key, None);
            }
        }
        if let Some(old) = &g.renamed_from {
            if local_group(sys, old).is_none() {
                self.rename_group(ctx, &g.name, old)?;
            } else {
                ctx.warnings.push(format!("group {} was not renamed back to {old}: that group exists", g.name));
            }
        }
        Ok(())
    }
}

/// `/etc/shadow` account expiry for an item: day 1 for "Account is disabled",
/// the day after GPMC's "Account expires" date, or `""` (never).
fn expire_days(item: &Item) -> Result<String> {
    if item.prop_bool("acctDisabled") {
        return Ok("1".into());
    }
    let date = item.prop("expires").trim();
    if date.is_empty() {
        return Ok(String::new());
    }
    let day = chrono::NaiveDate::parse_from_str(date.get(..10).unwrap_or(date), "%Y-%m-%d").with_context(|| format!("invalid expiry date {date:?}"))?;
    let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid date");
    Ok(((day - epoch).num_days() + 1).max(1).to_string())
}

/// The GECOS field an item asks for, or `None` to leave it. Update keeps the
/// parts the item leaves empty; Replace and Create set both.
fn gecos(item: &Item, current: &str, set_all: bool) -> Option<String> {
    let clean = |s: &str| s.chars().map(|c| if c == ':' || c == ',' || c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned();
    let full = clean(item.prop("fullName"));
    let desc = clean(item.prop("description"));
    if !set_all && full.is_empty() && desc.is_empty() {
        return None;
    }
    let full = if full.is_empty() && !set_all { current.split(',').next().unwrap_or("").to_owned() } else { full };
    let desc = if desc.is_empty() && !set_all { current.splitn(5, ',').nth(4).unwrap_or("").to_owned() } else { desc };
    Some(if desc.is_empty() { full } else { format!("{full},,,,{desc}") })
}

impl Handler for Lug {
    type Record = Record;

    fn kind(&self, item: &Item) -> String {
        kind(&item.tag, &item.clsid)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut Record) -> Result<Option<String>> {
        match item_type(&pi.item.tag, &pi.item.clsid) {
            Some("User") => self.apply_user(ctx, pi, record),
            Some(_) => self.apply_group(ctx, pi, record),
            None => Ok(Some(format!("<{}> is not a Local Users and Groups item", pi.item.tag))),
        }
    }

    fn revert(&mut self, ctx: &mut CseCtx, key: &str, record: &Record) -> Result<()> {
        if let Some(u) = &record.user {
            self.revert_user(ctx, u)?;
        }
        if let Some(g) = &record.group {
            self.revert_group(ctx, key, g)?;
        }
        Ok(())
    }

    fn finish(&mut self, ctx: &mut CseCtx) -> Vec<(String, String)> {
        let mut failed = Vec::new();
        let mut plans = std::mem::take(&mut self.plans);
        let admin_plan = self.admin.as_ref().and_then(|a| plans.remove(a).map(|p| (a.clone(), p)));
        for (group, plan) in &plans {
            if let Err(e) = self.write_members(ctx, group, plan, true, true) {
                failed.extend(plan.keys.iter().map(|k| (k.clone(), format!("group {group}: {e:#}"))));
            }
        }
        let mut sudo_plan = self.sudo.take();
        if admin_plan.is_none() && sudo_plan.is_none() {
            return failed;
        }
        let (admin, mut plan) = match admin_plan {
            Some((a, p)) => (a, p),
            None => {
                // Only the sudo groups change: the members, unchanged, still count for the rail below.
                let admin = self.admin.clone().unwrap_or_default();
                let members = local_group(ctx.sys, &admin).map(|g| g.members).unwrap_or_default();
                (admin, Plan { original: members.clone(), current: members, keys: Vec::new() })
            }
        };
        // Never leave the administrators group with nobody in it (root aside).
        let humans = |m: &[String]| m.iter().filter(|m| m.as_str() != "root").count();
        let (before, after) = match &sudo_plan {
            Some(s) => (humans(&plan.original) + s.original.len(), humans(&plan.current) + s.current.len()),
            None => (humans(&plan.original) + read_sudo_groups(ctx.sys).len(), humans(&plan.current) + read_sudo_groups(ctx.sys).len()),
        };
        if after == 0 && before > 0 {
            ctx.warnings.push(format!(
                "refused to remove every member of the administrators group {admin}: nobody would be left with administrator rights; its members were kept"
            ));
            for m in plan.original.clone() {
                if !plan.current.contains(&m) {
                    plan.current.push(m);
                }
            }
            if let Some(s) = &mut sudo_plan {
                for g in s.original.clone() {
                    if !s.current.contains(&g) {
                        s.current.push(g);
                    }
                }
            }
        }
        let keys: Vec<String> = plan.keys.iter().chain(sudo_plan.iter().flat_map(|s| s.keys.iter())).cloned().collect();
        let fail = |e: anyhow::Error, failed: &mut Vec<(String, String)>| failed.extend(keys.iter().map(|k| (k.clone(), format!("group {admin}: {e:#}"))));
        // Additions, then the sudo groups, then removals: the members that stay are never touched.
        if let Err(e) = self.write_members(ctx, &admin, &plan, true, false) {
            fail(e, &mut failed);
            return failed;
        }
        if let Some(s) = &sudo_plan {
            if let Err(e) = self.write_sudo(ctx, s) {
                fail(e, &mut failed);
                return failed;
            }
        }
        if let Err(e) = self.write_members(ctx, &admin, &plan, false, true) {
            fail(e, &mut failed);
        }
        failed
    }
}

#[cfg(test)]
mod tests;
