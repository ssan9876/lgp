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
//! are never changed, renamed, locked or deleted; root is never removed from a
//! group; the admin and users groups, system groups (outside GID_MIN..GID_MAX),
//! a group that is some user's primary group and a group sudoers names are
//! never deleted or renamed; members are added before any are removed, and
//! members that stay are never touched, so the admin group is never without the
//! members a refresh keeps or adds; the admin group is never emptied of every
//! member and every sudo group (which count only when sudo reads
//! `/etc/sudoers.d`), by removals or by deleting its last member; a domain
//! member (`CORP\name`) is never matched to a local account, also when it is to
//! be removed and NSS cannot find it; and an item with a member that cannot be
//! resolved changes nothing. Membership changes are batched over the refresh and
//! written per group at the end, against the group as it is then. Every write is
//! a single `gpasswd`/`useradd`/`usermod`/`chage`/`groupmod` call (which lock and
//! rewrite the account files atomically) or a sudoers file checked with
//! `visudo` before it is renamed into place.
//!
//! **Restricted Groups** (Security Settings, [`crate::cse::security::restricted_groups`])
//! apply after preferences and win, as on Windows: an item that changes a group a
//! `__Members` line sets is skipped as overridden (its members' removal waits
//! too), and a member a `__Memberof` line adds is never removed here, so the two
//! never undo each other. An item that adds a member Restricted Groups added takes
//! it over, so it stays when Restricted Groups stops applying.
//! `/etc/sudoers.d/lgp-admins` has one part for each (the file's single writer is
//! [`write_admin_sudo`]); each changes and reverts only its own part, and the
//! preferences' groups an administrators `__Members` line leaves out are kept in
//! their part, commented out.

use super::{process, Handler, ItemOutcome, ItemResult, PrefItem, Records, Unfinished};
use crate::cse::groups::nss_name;
use crate::cse::security::restricted_groups::{self, Overrides};
use crate::cse::{header, sudo, Cse, CseCtx, Outcome};
use crate::distro::{Distro, Family};
use crate::sys::{write_atomic, Cmd, Sys};
use anyhow::{anyhow, bail, Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::targeting::strip_domain;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    /// The account the item targets (`userName`): a record is about one target.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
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
    /// The group the item targets: the built-in SID, or `groupName`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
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
        let mut handler = Lug::new(ctx)?;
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
pub(crate) struct PwEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

pub(crate) fn passwd(sys: &Sys) -> Vec<PwEntry> {
    let text = sys.read_string_opt("/etc/passwd").ok().flatten().unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() >= 7).then(|| {
                Some(PwEntry { name: f[0].to_owned(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, gecos: f[4].to_owned(), shell: f[6].trim().to_owned() })
            })?
        })
        .collect()
}

pub(crate) fn groups(sys: &Sys) -> Vec<GrEntry> {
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

pub(crate) fn local_user(sys: &Sys, name: &str) -> Option<PwEntry> {
    passwd(sys).into_iter().find(|u| u.name == name)
}

pub(crate) fn local_group(sys: &Sys, name: &str) -> Option<GrEntry> {
    groups(sys).into_iter().find(|g| g.name == name)
}

/// Field `index` (0-based) of the user's `/etc/shadow` line.
pub(crate) fn shadow_field(sys: &Sys, name: &str, index: usize) -> String {
    let text = sys.read_string_opt("/etc/shadow").ok().flatten().unwrap_or_default();
    text.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name).and_then(|f| f.get(index).map(|v| v.trim().to_owned())).unwrap_or_default()
}

/// A numeric setting from login.defs (openSUSE: `/usr/etc/login.defs` and lgp's drop-in).
pub(crate) fn login_defs(sys: &Sys, key: &str, default: u32) -> u32 {
    let text = crate::cse::security::account::login_defs_text(sys);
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
pub(crate) fn valid_member(name: &str) -> bool {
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

/// Starts the part of [`ADMIN_SUDOERS`] the preferences write (also what comes before any marker).
const PREFS_PART: &str = "# Group Policy Preferences > Local Users and Groups:";
/// Starts the part Restricted Groups writes ([`crate::cse::security::restricted_groups`]).
const RESTRICTED_PART: &str = "# Security Settings > Restricted Groups:";
/// Starts it while Restricted Groups sets the administrators' members
/// (`__Members`): the preferences' groups it does not list are commented out.
const RESTRICTED_SETS: &str = "# Security Settings > Restricted Groups, which sets the members of the administrators group:";
/// Before a preference group that line leaves out.
const OVERRIDDEN: &str = "# overridden by Restricted Groups: ";

/// The groups [`ADMIN_SUDOERS`] gives the administrators' sudo rights, by who put
/// them there. Each part is changed by its own extension only and the other is
/// kept as it is, so both revert independently; a group may be in both. The file
/// written is composed from both: the preferences' part, minus the groups an
/// administrators `__Members` line leaves out ([`AdminSudo::exclusive`]), plus
/// Restricted Groups' part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminSudo {
    /// Local Users and Groups preferences: what they ask for, including the
    /// groups Restricted Groups overrides.
    pub prefs: Vec<String>,
    /// Security Settings > Restricted Groups.
    pub restricted: Vec<String>,
    /// Restricted Groups sets the administrators' members: only the groups in
    /// `restricted` have the rights (Restricted Groups' setting).
    pub exclusive: bool,
}

fn sudoers_group_name(rest: &str) -> String {
    let mut name = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => name.extend(chars.next()),
            c if c.is_whitespace() => break,
            c => name.push(c),
        }
    }
    name
}

impl AdminSudo {
    pub fn read(sys: &Sys) -> AdminSudo {
        let text = sys.read_string_opt(ADMIN_SUDOERS).ok().flatten().unwrap_or_default();
        let mut out = AdminSudo::default();
        let mut restricted = false;
        for line in text.lines() {
            match line.trim() {
                PREFS_PART => restricted = false,
                RESTRICTED_PART => restricted = true,
                RESTRICTED_SETS => (restricted, out.exclusive) = (true, true),
                _ => {}
            }
            let rest = match (line.strip_prefix('%'), line.strip_prefix(OVERRIDDEN).and_then(|l| l.strip_prefix('%'))) {
                (Some(r), _) => r,
                (None, Some(r)) if !restricted => r,
                _ => continue,
            };
            let name = sudoers_group_name(rest);
            if !name.is_empty() {
                if restricted { &mut out.restricted } else { &mut out.prefs }.push(name);
            }
        }
        out
    }

    /// Whether a preference group is left out by Restricted Groups.
    fn left_out(&self, g: &String) -> bool {
        self.exclusive && !self.restricted.contains(g)
    }

    /// Every group that has the administrators' sudo rights, once each.
    pub fn effective(&self) -> BTreeSet<&String> {
        self.prefs.iter().filter(|g| !self.left_out(g)).chain(&self.restricted).collect()
    }

    /// The file: both parts, the preference groups Restricted Groups leaves out
    /// commented out (so the preferences' part is kept whole).
    pub(crate) fn file(&self) -> String {
        let mut s = header("#", "groups with the administrators' sudo rights (Local Users and Groups preferences, Restricted Groups)");
        s.push_str("# Linux groups cannot contain groups, so each of these gets the administrators' sudo rights.\n");
        let line = |g: &String| format!("%{} ALL=(ALL:ALL) ALL\n", sudo::escape(g));
        if !self.prefs.is_empty() {
            s.push_str(PREFS_PART);
            s.push('\n');
            for g in &self.prefs {
                if self.left_out(g) {
                    s.push_str(OVERRIDDEN);
                }
                s.push_str(&line(g));
            }
        }
        if !self.restricted.is_empty() || self.exclusive {
            s.push_str(if self.exclusive { RESTRICTED_SETS } else { RESTRICTED_PART });
            s.push('\n');
            for g in &self.restricted {
                s.push_str(&line(g));
            }
        }
        s
    }
}

/// Sudo rights file: groups listed one per line as `%name ALL=(ALL:ALL) ALL`, in
/// one part per extension. The preferences' part.
fn read_sudo_groups(sys: &Sys) -> Vec<String> {
    AdminSudo::read(sys).prefs
}

#[cfg(test)]
pub(crate) fn sudo_file(prefs: &[String], restricted: &[String]) -> String {
    AdminSudo { prefs: prefs.to_vec(), restricted: restricted.to_vec(), exclusive: false }.file()
}

/// Writes [`ADMIN_SUDOERS`] with both parts (removed when no group is left): a
/// temporary file next to it, checked with `visudo`, then renamed into place.
/// The one writer of the file. `Ok(Some(why))`: not written.
pub(crate) fn write_admin_sudo(ctx: &mut CseCtx, sudo: &AdminSudo) -> Result<Option<String>> {
    let sys = ctx.sys;
    if sudo.prefs.is_empty() && sudo.restricted.is_empty() {
        sys.remove_file(ADMIN_SUDOERS)?;
        return Ok(None);
    }
    if !sys.have("sudo") {
        bail!("sudo is not installed, so groups cannot be given administrator rights");
    }
    if !sys.have("visudo") {
        return Ok(Some(format!("visudo is not installed, so {ADMIN_SUDOERS} cannot be checked; it was not written")));
    }
    if !sys.dry_run {
        let path = sys.path(ADMIN_SUDOERS);
        // sudo skips files with a '.' in /etc/sudoers.d, so the temporary file is never read.
        let tmp = sys.path("/etc/sudoers.d/.lgp-admins.new");
        write_atomic(&tmp, sudo.file().as_bytes(), 0o440)?;
        let checked = sys.query(Cmd::new("visudo").args(["-c", "-q", "-f", &tmp.display().to_string()]));
        let rejected = match checked {
            Ok(out) if out.ok() => None,
            Ok(out) => Some(out.error_text()),
            Err(e) => Some(format!("{e:#}")),
        };
        if let Some(why) = rejected {
            let _ = std::fs::remove_file(&tmp);
            bail!("visudo rejected {ADMIN_SUDOERS}, kept the previous one: {why}");
        }
        std::fs::rename(&tmp, &path).with_context(|| format!("cannot replace {}", path.display()))?;
    }
    if !sudoers_reads_dropins(sys) {
        ctx.warnings.push(format!("{} has no `@includedir /etc/sudoers.d`, so sudo ignores {ADMIN_SUDOERS}", sudoers(sys).0));
    }
    Ok(None)
}

/// The sudoers file sudo reads and its text: `/etc/sudoers`, else openSUSE's
/// `/usr/etc/sudoers` (Tumbleweed and Leap 16 ship only that one).
pub(crate) fn sudoers(sys: &Sys) -> (String, String) {
    sys.read_etc_or_vendor("/etc/sudoers").ok().flatten().unwrap_or_else(|| ("/etc/sudoers".into(), String::new()))
}

/// Whether the sudoers file reads `/etc/sudoers.d` (so [`ADMIN_SUDOERS`] counts).
pub(crate) fn sudoers_reads_dropins(sys: &Sys) -> bool {
    let (_, text) = sudoers(sys);
    text.lines().any(|l| {
        let mut w = l.split_whitespace();
        matches!(w.next(), Some("#includedir" | "@includedir")) && w.next().map(|d| d.trim_end_matches('/')) == Some("/etc/sudoers.d")
    })
}

/// The groups a sudoers file names (`%name`, `%:name`), escapes resolved.
pub(crate) fn sudoers_groups(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with('#') && !line.starts_with("#include") {
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '%' {
                continue;
            }
            if chars.peek() == Some(&':') {
                chars.next();
            }
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                match c {
                    '\\' => {
                        chars.next();
                        name.extend(chars.next());
                    }
                    c if c.is_whitespace() || ",:=()!".contains(c) => break,
                    c => {
                        name.push(c);
                        chars.next();
                    }
                }
            }
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
    out
}

/// The members the preferences' items added to and removed from local group
/// `group`, from their records (for Restricted Groups, which runs after them).
pub(crate) fn preference_members(state: &crate::state::State, group: &str) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let records: Records<Record> = state.cse_get("gpp-groups")?;
    let (mut added, mut removed) = (BTreeSet::new(), BTreeSet::new());
    for g in records.items.values().filter_map(|r| r.record.group.as_ref()).filter(|g| g.name == group) {
        added.extend(g.added.iter().cloned());
        removed.extend(g.removed.iter().cloned());
    }
    Ok((added, removed))
}

/// Restricted Groups removed `member` from `group`, which a preference item had
/// added (its removal may be pending): the items' records forget it, so that
/// neither side puts it back.
pub(crate) fn settle_preference_added(state: &mut crate::state::State, group: &str, member: &str) -> Result<()> {
    let mut records: Records<Record> = state.cse_get("gpp-groups")?;
    let mut changed = false;
    for g in records.items.values_mut().filter_map(|r| r.record.group.as_mut()).filter(|g| g.name == group) {
        let before = g.added.len();
        g.added.retain(|m| m != member);
        changed |= g.added.len() != before;
    }
    if changed {
        state.cse_set("gpp-groups", &records);
    }
    Ok(())
}

/// Whether `/etc/sudoers` or a file in `/etc/sudoers.d` names group `name`.
fn sudoers_name_group(sys: &Sys, name: &str) -> bool {
    let mut files = vec!["/etc/sudoers".to_owned()];
    if let Ok(dir) = std::fs::read_dir(sys.path("/etc/sudoers.d")) {
        files.extend(dir.flatten().map(|e| format!("/etc/sudoers.d/{}", e.file_name().to_string_lossy())));
    }
    files.iter().any(|f| sudoers_groups(&sys.read_string_opt(f).ok().flatten().unwrap_or_default()).iter().any(|g| g == name))
}

/// Members of one group (or the groups with the administrators' sudo rights),
/// changed in memory during the refresh and written at the end.
#[derive(Debug, Default)]
struct Plan {
    original: Vec<String>,
    current: Vec<String>,
    keys: Vec<String>,
    /// Which item removed which member: a refusal names those items.
    removed_by: Vec<(String, String)>,
}

impl Plan {
    fn new(members: Vec<String>) -> Self {
        Plan { original: members.clone(), current: members, ..Default::default() }
    }

    fn touch(&mut self, key: &str) {
        if !self.keys.iter().any(|k| k == key) {
            self.keys.push(key.to_owned());
        }
    }

    /// Adds back every member a removal took out; returns the items that removed them.
    fn keep_all(&mut self) -> BTreeSet<String> {
        let keys = self.removed_by.iter().filter(|(m, _)| !self.current.contains(m)).map(|(_, k)| k.clone()).collect();
        for m in self.original.clone() {
            if !self.current.contains(&m) {
                self.current.push(m);
            }
        }
        keys
    }
}

pub(crate) enum Member {
    User(String),
    Group(String),
    Unknown(String),
}

/// Finds members (`CORP\jdoe`, `LINUX01\admin`, `jdoe`) by the name NSS reports.
pub(crate) struct Resolver {
    /// The computer's name, without `$`: `LINUX01\name` is a local account.
    pub computer: String,
    /// The AD domain (DNS name).
    pub domain: String,
}

impl Resolver {
    pub fn new(ctx: &CseCtx) -> Self {
        Resolver {
            computer: ctx.cfg.map(|c| c.computer_account.trim_end_matches('$').to_owned()).unwrap_or_default(),
            domain: ctx.cfg.map(|c| c.domain.clone()).unwrap_or_default(),
        }
    }

    /// Resolves a `<Member name="CORP\jdoe" sid="...">` to the name NSS reports.
    pub fn resolve_member(&self, sys: &Sys, name: &str, sid: &str) -> Member {
        if !sid.is_empty() && !sid.starts_with("S-1-5-21-") {
            return Member::Unknown(format!("built-in or well-known principal {sid} has no Linux counterpart"));
        }
        if name.is_empty() {
            return Member::Unknown("the member has no name (lgp resolves members by name)".into());
        }
        let local = self.is_local_name(name);
        let sam = strip_domain(name);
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

    /// `name` or `COMPUTER\name`: a local account (`name@domain` is a domain one).
    pub fn is_local_name(&self, name: &str) -> bool {
        match name.rsplit_once('\\') {
            Some((d, _)) => d.eq_ignore_ascii_case(&self.computer),
            None => !name.contains('@'),
        }
    }
}

/// A member of an item, resolved before anything changes.
enum Change {
    Add(Member),
    Remove(Member),
    /// A local account NSS does not know: removed by name.
    RemoveName(String),
}

struct Lug {
    admin: Option<String>,
    uid_min: u32,
    uid_max: u32,
    gid_min: u32,
    gid_max: u32,
    resolver: Resolver,
    /// What Restricted Groups (Security Settings) sets: it wins.
    overrides: Overrides,
    /// Sudo is installed and reads `/etc/sudoers.d`: the groups in [`ADMIN_SUDOERS`] are administrators.
    sudo_counts: bool,
    plans: BTreeMap<String, Plan>,
    sudo: Option<Plan>,
}

impl Lug {
    fn new(ctx: &CseCtx) -> Result<Self> {
        let sys = ctx.sys;
        Ok(Lug {
            admin: admin_group(sys, ctx.distro),
            uid_min: login_defs(sys, "UID_MIN", 1000),
            uid_max: login_defs(sys, "UID_MAX", 60000),
            gid_min: login_defs(sys, "GID_MIN", 1000),
            gid_max: login_defs(sys, "GID_MAX", 60000),
            resolver: Resolver::new(ctx),
            overrides: restricted_groups::overrides(ctx)?,
            sudo_counts: sys.have("sudo") && sudoers_reads_dropins(sys),
            plans: BTreeMap::new(),
            sudo: None,
        })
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

    /// Why this local group must not be deleted or renamed, if so.
    fn protected_group(&self, sys: &Sys, g: &GrEntry) -> Option<String> {
        let name = g.name.as_str();
        if self.is_admin(name) || name == "users" || name == "root" || g.gid == 0 {
            return Some(format!("{name} is never deleted or renamed"));
        }
        if g.gid < self.gid_min || g.gid > self.gid_max {
            return Some(format!("{name} is a system group (gid {} is outside GID_MIN..GID_MAX {}..{})", g.gid, self.gid_min, self.gid_max));
        }
        if let Some(u) = passwd(sys).into_iter().find(|u| u.gid == g.gid) {
            return Some(format!("{name} is the primary group of user {}", u.name));
        }
        if sudoers_name_group(sys, name) {
            return Some(format!("sudoers names group {name}, so it is never deleted or renamed"));
        }
        None
    }

    /// Why deleting `user` would leave the administrators group with nobody in it
    /// (root aside): counts only the members and sudo groups that stay.
    fn last_admin(&self, sys: &Sys, user: &str) -> Option<String> {
        let admin = self.admin.as_ref()?;
        let live = local_group(sys, admin)?.members;
        if !live.iter().any(|m| m == user) {
            return None;
        }
        let stays = |m: &String| self.plans.get(admin).is_none_or(|p| p.current.contains(m));
        let others = live.iter().filter(|m| m.as_str() != user && m.as_str() != "root" && stays(m)).count();
        let groups = self.sudo_count(sys, self.sudo.as_ref().map(|p| p.current.as_slice()));
        (others + groups == 0).then(|| format!("{user} is the last member of the administrators group {admin}; nobody would be left with administrator rights"))
    }

    /// How many groups have the administrators' sudo rights (0 if sudo does not
    /// read them), with the preferences' part `prefs` if given.
    fn sudo_count(&self, sys: &Sys, prefs: Option<&[String]>) -> usize {
        if !self.sudo_counts {
            return 0;
        }
        let mut file = AdminSudo::read(sys);
        if let Some(p) = prefs {
            file.prefs = p.to_vec();
        }
        file.effective().len()
    }

    fn plan(&mut self, sys: &Sys, group: &str, key: &str) -> &mut Plan {
        let plan = self.plans.entry(group.to_owned()).or_insert_with(|| Plan::new(local_group(sys, group).map(|g| g.members).unwrap_or_default()));
        plan.touch(key);
        plan
    }

    fn sudo_plan(&mut self, sys: &Sys, key: &str) -> &mut Plan {
        let plan = self.sudo.get_or_insert_with(|| Plan::new(read_sudo_groups(sys)));
        plan.touch(key);
        plan
    }

    fn add_member(&mut self, sys: &Sys, group: &str, member: &str, key: &str, rec: Option<&mut GroupRecord>) {
        let rg_added = self.overrides.added(group, member);
        let plan = self.plan(sys, group, key);
        if plan.current.iter().any(|m| m == member) {
            // Restricted Groups added it: the item takes it over, so that it stays
            // when Restricted Groups stops applying.
            if let Some(r) = rec.filter(|_| rg_added) {
                if !r.added.iter().any(|m| m == member) {
                    r.added.push(member.to_owned());
                }
            }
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
        if self.overrides.adds(group, member) {
            ctx.warnings.push(format!("{member} stays in group {group}: Restricted Groups (Security Settings) adds it"));
            return;
        }
        // Restricted Groups' records say it added the member (its removal may be
        // pending): not a member from before, so the item never puts it back.
        let rg_added = self.overrides.added(group, member);
        let plan = self.plan(ctx.sys, group, key);
        let Some(i) = plan.current.iter().position(|m| m == member) else { return };
        plan.current.remove(i);
        plan.removed_by.push((member.to_owned(), key.to_owned()));
        if let Some(r) = rec {
            if let Some(i) = r.added.iter().position(|m| m == member) {
                r.added.remove(i);
            } else if !rg_added && !r.removed.iter().any(|m| m == member) {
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
        plan.removed_by.push((group.to_owned(), key.to_owned()));
        if let Some(r) = rec {
            if let Some(i) = r.sudo_added.iter().position(|g| g == group) {
                r.sudo_added.remove(i);
            } else if !r.sudo_removed.iter().any(|g| g == group) {
                r.sudo_removed.push(group.to_owned());
            }
        }
    }

    /// Resolves every member of a group item. An unresolved addition fails the
    /// item (before anything changed); an unresolved domain member to remove is
    /// skipped with a warning, never matched to a local account.
    fn members(&self, ctx: &mut CseCtx, group: &str, item: &Item) -> Result<Vec<(Change, String)>> {
        let mut out = Vec::new();
        let mut errors = Vec::new();
        let members = item.properties.child("Members").map(|m| m.children_named("Member").cloned().collect::<Vec<_>>()).unwrap_or_default();
        for m in members {
            let (name, sid) = (m.attr("name").unwrap_or("").trim(), m.attr("sid").unwrap_or("").trim());
            let shown = if name.is_empty() {
                if sid.is_empty() {
                    "?"
                } else {
                    sid
                }
            } else {
                name
            }
            .to_owned();
            let add = !m.attr("action").unwrap_or("ADD").trim().eq_ignore_ascii_case("REMOVE");
            match self.resolver.resolve_member(ctx.sys, name, sid) {
                Member::Unknown(why) if add => errors.push(format!("{shown} not added: {why}")),
                Member::Unknown(why) if name.is_empty() || !self.resolver.is_local_name(name) => {
                    ctx.warnings.push(format!("group {group}: {shown} not removed: {why}; a domain member is never matched to a local account"));
                }
                Member::Unknown(_) => out.push((Change::RemoveName(strip_domain(name).to_owned()), shown)),
                found if add => out.push((Change::Add(found), shown)),
                found => out.push((Change::Remove(found), shown)),
            }
        }
        if !errors.is_empty() {
            bail!("group {group}: {}; nothing was changed", errors.join("; "));
        }
        Ok(out)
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

    /// What a group item's record is keyed to: the built-in SID, or the group name.
    fn group_key(item: &Item, name: &str, builtin: bool) -> String {
        if builtin {
            item.prop("groupSid").trim().to_ascii_uppercase()
        } else {
            name.to_owned()
        }
    }

    /// Deletes a local group unless a rail forbids it (returned as `Some(why)`).
    fn delete_group(&mut self, ctx: &mut CseCtx, name: &str) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(g) = local_group(sys, name) else {
            return Ok(nss_name(sys, "group", name).map(|_| format!("{name} is not a local group")));
        };
        if let Some(why) = self.protected_group(sys, &g) {
            return Ok(Some(why));
        }
        self.plans.remove(name);
        sys.exec_ok(Cmd::new("groupdel").args(["--", name]))?;
        ctx.changes.push(format!("deleted group {name}"));
        Ok(None)
    }

    /// Deletes a local user unless a rail forbids it (returned as `Some(why)`).
    fn delete_user(&mut self, ctx: &mut CseCtx, name: &str) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(u) = local_user(sys, name) else {
            return Ok(nss_name(sys, "passwd", name).map(|_| format!("{name} is not a local account")));
        };
        if let Some(why) = self.protected_user(&u).or_else(|| self.last_admin(sys, name)) {
            return Ok(Some(why));
        }
        sys.exec_ok(Cmd::new("userdel").args(["--", name]))?;
        ctx.changes.push(format!("deleted local user {name} (home directory kept)"));
        Ok(None)
    }

    /// Renames a local group unless a rail forbids it (returned as `Some(why)`).
    fn rename_group(&mut self, ctx: &mut CseCtx, from: &str, to: &str) -> Result<Option<String>> {
        if let Some(why) = local_group(ctx.sys, from).and_then(|g| self.protected_group(ctx.sys, &g)) {
            return Ok(Some(why));
        }
        self.flush_group(ctx, from)?;
        ctx.sys.exec_ok(Cmd::new("groupmod").args(["-n", to, "--", from]))?;
        ctx.changes.push(format!("renamed group {from} to {to}"));
        Ok(None)
    }

    fn apply_group(&mut self, ctx: &mut CseCtx, pi: &PrefItem, rec: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        let sys = ctx.sys;
        let (target, builtin) = match self.group_target(item)? {
            Ok(t) => t,
            Err(skip) => return Ok(Some(skip)),
        };
        // Restricted Groups sets this group's members exactly: it wins, and this item
        // changes nothing (else the two would undo each other at every refresh).
        let renamed = rec.group.as_ref().map(|g| g.name.as_str()).filter(|n| !n.is_empty());
        if let Some(why) = self.overrides.overridden(&target).or_else(|| renamed.and_then(|n| self.overrides.overridden(n))) {
            return Ok(Some(why));
        }
        let new_name = item.prop("newName").trim().to_owned();
        if item.action == Action::Delete {
            if builtin {
                return Ok(Some(format!("refused: {target} stands for a Windows built-in group and is never deleted")));
            }
            return Ok(self.delete_group(ctx, &target)?.map(|why| format!("refused to delete group {target}: {why}")));
        }
        // The record changes only once the item changes something: until then an
        // early return or error leaves it as it was.
        let mut g = rec.group.clone().unwrap_or_default();
        let mut name = target.clone();
        if local_group(sys, &name).is_none() && !g.name.is_empty() && g.name != name {
            // lgp renamed it at an earlier refresh (the record says so, and the gid still matches).
            if local_group(sys, &g.name).is_some_and(|e| g.gid.is_none_or(|gid| gid == e.gid)) {
                name = g.name.clone();
            }
        }
        let exists = local_group(sys, &name).is_some();
        if exists && item.action == Action::Create {
            return Ok(None); // Create leaves an existing group alone.
        }
        // Everything is checked before anything changes: an item that cannot be
        // applied whole changes nothing.
        let changes = self.members(ctx, &target, item)?;
        if !builtin && !new_name.is_empty() && new_name != name {
            if !valid_account(&new_name) {
                bail!("{new_name:?} is not a valid Linux group name");
            }
            if local_group(sys, &new_name).is_some() || nss_name(sys, "group", &new_name).is_some() {
                if !exists {
                    return Ok(Some(format!("group {name} does not exist and {new_name} does; lgp has no record of renaming it, so it is left alone")));
                }
                bail!("cannot rename group {name} to {new_name}: that group exists");
            }
        }
        if !exists {
            if builtin {
                bail!("group {name} does not exist on this computer");
            }
            if nss_name(sys, "group", &name).is_some() {
                return Ok(Some(format!("{name} is a domain group; Local Users and Groups manages local groups only")));
            }
            sys.exec_ok(Cmd::new("groupadd").args(["--", &name]))?;
            ctx.changes.push(format!("created group {name}"));
            g = GroupRecord { name: name.clone(), created: true, gid: local_group(sys, &name).map(|e| e.gid), ..Default::default() };
        }
        g.target = Self::group_key(item, &target, builtin);
        g.name = name.clone();
        if g.gid.is_none() {
            g.gid = local_group(sys, &name).map(|e| e.gid);
        }
        let result = self.change_group(ctx, pi, &mut name, builtin, &new_name, changes, &mut g);
        rec.group = Some(g);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn change_group(
        &mut self,
        ctx: &mut CseCtx,
        pi: &PrefItem,
        name: &mut String,
        builtin: bool,
        new_name: &str,
        changes: Vec<(Change, String)>,
        g: &mut GroupRecord,
    ) -> Result<Option<String>> {
        let item = &pi.item;
        let sys = ctx.sys;
        let key = pi.key.as_str();
        if !new_name.is_empty() && new_name != name.as_str() {
            if builtin {
                ctx.warnings.push(format!("group {name} stands for a Windows built-in group; it is not renamed to {new_name}"));
            } else {
                if let Some(why) = self.rename_group(ctx, name, new_name)? {
                    return Ok(Some(format!("refused to rename group {name} to {new_name}: {why}; the item is not applied")));
                }
                if g.renamed_from.is_none() {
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
        for (change, shown) in changes {
            match change {
                Change::Add(Member::User(u)) => self.add_member(sys, name, &u, key, Some(&mut *g)),
                Change::Remove(Member::User(u)) => self.remove_member(ctx, name, &u, key, Some(&mut *g)),
                Change::Add(Member::Group(grp)) if is_admin => self.add_sudo(sys, &grp, key, Some(&mut *g)),
                Change::Remove(Member::Group(grp)) if is_admin => self.remove_sudo(sys, &grp, key, Some(&mut *g)),
                Change::Add(Member::Group(grp)) | Change::Remove(Member::Group(grp)) => {
                    ctx.warnings.push(format!("group {name}: {shown} ({grp}) is a group, and Linux groups cannot contain groups; skipped"));
                }
                Change::Add(Member::Unknown(_)) | Change::Remove(Member::Unknown(_)) => {}
                Change::RemoveName(n) => {
                    if self.plans[name.as_str()].current.contains(&n) {
                        self.remove_member(ctx, name, &n, key, Some(&mut *g));
                    }
                }
            }
        }
        if !item.prop("description").trim().is_empty() {
            log::debug!("group {name}: the description is ignored (Linux groups have none)");
        }
        Ok(None)
    }

    /// Writes one group's membership: additions first, then removals. Diffs
    /// against the group as it is now, so a member that is already in (or
    /// already gone, e.g. with its deleted account) is not touched again.
    fn write_members(&self, ctx: &mut CseCtx, group: &str, plan: &Plan, add: bool, remove: bool) -> Result<()> {
        let sys = ctx.sys;
        let live = local_group(sys, group).map(|g| g.members).unwrap_or_default();
        if add {
            for m in plan.current.iter().filter(|m| !plan.original.contains(m) && !live.contains(m)) {
                sys.exec_ok(Cmd::new("gpasswd").args(["-a", m, group]))?;
                ctx.changes.push(format!("added {m} to group {group}"));
            }
        }
        if remove {
            for m in plan.original.iter().filter(|m| !plan.current.contains(m) && live.contains(m) && m.as_str() != "root") {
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

    /// Writes [`ADMIN_SUDOERS`]: a temporary file next to it, checked with
    /// `visudo`, then renamed into place. `Ok(Some(why))`: not written.
    fn write_sudo(&self, ctx: &mut CseCtx, plan: &Plan) -> Result<Option<String>> {
        if plan.current == plan.original {
            return Ok(None);
        }
        // Only the preferences' part changes; Restricted Groups' part is kept as it is.
        let mut sudo = AdminSudo::read(ctx.sys);
        sudo.prefs = plan.current.clone();
        if let Some(why) = write_admin_sudo(ctx, &sudo)? {
            return Ok(Some(why));
        }
        for gname in plan.current.iter().filter(|g| !plan.original.contains(g)) {
            ctx.changes.push(format!("gave group {gname} administrator rights (sudo, {ADMIN_SUDOERS})"));
        }
        for gname in plan.original.iter().filter(|g| !plan.current.contains(g)) {
            ctx.changes.push(format!("took administrator rights (sudo) from group {gname}"));
        }
        Ok(None)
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
        let target = match self.user_target(item)? {
            Ok(n) => n,
            Err(skip) => return Ok(Some(skip)),
        };
        let mut name = target.clone();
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
            return Ok(self.delete_user(ctx, &name)?.map(|why| format!("refused to delete user {name}: {why}")));
        }
        let mut entry = local_user(sys, &name);
        if entry.is_none() {
            if let Some(u) = rec.user.as_ref().filter(|u| u.name != name) {
                // lgp renamed it at an earlier refresh (the record says so, and the uid still matches).
                if let Some(e) = local_user(sys, &u.name).filter(|e| u.uid.is_none_or(|uid| uid == e.uid)) {
                    name = u.name.clone();
                    entry = Some(e);
                }
            }
        }
        let expire = expire_days(item)?;
        let rename = !new_name.is_empty() && new_name != name;
        if rename {
            if !valid_account(&new_name) {
                bail!("{new_name:?} is not a valid Linux user name");
            }
            if local_user(sys, &new_name).is_some() || nss_name(sys, "passwd", &new_name).is_some() {
                if entry.is_none() {
                    return Ok(Some(format!("user {name} does not exist and {new_name} does; lgp has no record of renaming it, so it is left alone")));
                }
                bail!("cannot rename user {name} to {new_name}: that account exists");
            }
        }
        let Some(entry) = entry else {
            if nss_name(sys, "passwd", &name).is_some() {
                return Ok(Some(format!("{name} is a domain account; Local Users and Groups manages local accounts only")));
            }
            let create_as = if new_name.is_empty() { name.clone() } else { new_name.clone() };
            let mut cmd = Cmd::new("useradd");
            if let Some(gecos) = gecos(item, "", true).filter(|g| !g.is_empty()) {
                cmd = cmd.args(["-c", &gecos]);
            }
            if !expire.is_empty() {
                cmd = cmd.args(["-e", &expire]);
            }
            sys.exec_ok(cmd.args(["--", &create_as]))?;
            ctx.changes.push(format!("created local user {create_as} (password locked)"));
            rec.user =
                Some(UserRecord { name: create_as.clone(), target, created: true, uid: local_user(sys, &create_as).map(|u| u.uid), ..Default::default() });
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
        // Disabling (or expiring) the last administrator is like deleting it: with no
        // root password, nobody could get administrator rights back.
        if !is_expired(&shadow_field(sys, &name, 7)) && is_expired(&expire) {
            if let Some(why) = self.last_admin(sys, &name) {
                return Ok(Some(format!("refused to disable user {name}: {why}")));
            }
        }
        let r = rec.user.get_or_insert_with(UserRecord::default);
        r.name = name.clone();
        r.target = target;
        r.uid = r.uid.or(Some(entry.uid));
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
        if rename {
            sys.exec_ok(Cmd::new("usermod").args(["-l", &new_name, "--", &name]))?;
            ctx.changes.push(format!("renamed user {name} to {new_name} (home directory and group unchanged)"));
            if !r.created && r.renamed_from.is_none() {
                r.renamed_from = Some(name.clone());
            }
            r.name = new_name;
        }
        Ok(None)
    }

    fn revert_user(&mut self, ctx: &mut CseCtx, r: &UserRecord) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(entry) = local_user(sys, &r.name) else { return Ok(None) }; // gone already
        if r.uid.is_some_and(|uid| uid != entry.uid) {
            ctx.warnings.push(format!("local user {} has another uid than the account lgp changed; left alone", r.name));
            return Ok(None);
        }
        if r.created {
            return Ok(self.delete_user(ctx, &r.name)?.map(|why| format!("local user {} was not deleted: {why}", r.name)));
        }
        if let Some(why) = self.protected_user(&entry) {
            return Ok(Some(format!("user {} was not restored: {why}", r.name)));
        }
        if let Some(gecos) = r.gecos.as_ref().filter(|g| **g != entry.gecos) {
            sys.exec_ok(Cmd::new("usermod").args(["-c", gecos, "--", &r.name]))?;
        }
        if let Some(e) = r.expire.as_ref().filter(|e| **e != shadow_field(sys, &r.name, 7)) {
            sys.exec_ok(Cmd::new("chage").args(["-E", if e.is_empty() { "-1" } else { e }, &r.name]))?;
        }
        if let Some(m) = r.max_days.as_ref().filter(|m| **m != shadow_field(sys, &r.name, 4)) {
            sys.exec_ok(Cmd::new("chage").args(["-M", if m.is_empty() { "-1" } else { m }, &r.name]))?;
        }
        if let Some(old) = r.renamed_from.as_ref().filter(|old| **old != r.name) {
            if local_user(sys, old).is_some() || nss_name(sys, "passwd", old).is_some() {
                return Ok(Some(format!("user {} was not renamed back to {old}: that account exists", r.name)));
            }
            sys.exec_ok(Cmd::new("usermod").args(["-l", old, "--", &r.name]))?;
        }
        ctx.changes.push(format!("restored user {}", r.renamed_from.as_ref().unwrap_or(&r.name)));
        Ok(None)
    }

    fn revert_sudo(&mut self, sys: &Sys, key: &str, g: &GroupRecord) {
        for s in &g.sudo_added {
            self.remove_sudo(sys, s, key, None);
        }
        for s in &g.sudo_removed {
            self.add_sudo(sys, s, key, None);
        }
    }

    fn revert_group(&mut self, ctx: &mut CseCtx, key: &str, g: &GroupRecord) -> Result<Option<String>> {
        let sys = ctx.sys;
        let Some(entry) = local_group(sys, &g.name) else { return Ok(None) }; // gone already
        if g.gid.is_some_and(|gid| gid != entry.gid) {
            ctx.warnings.push(format!("group {} has another gid than the group lgp changed; left alone", g.name));
            return Ok(None);
        }
        // While Restricted Groups sets the group's members, the members wait; the
        // sudo rights are the preferences' own part of the file, reverted now.
        if let Some(why) = self.overrides.overridden(&g.name) {
            if self.is_admin(&g.name) {
                self.revert_sudo(sys, key, g);
            }
            return Ok(Some(why));
        }
        if g.created {
            return Ok(self.delete_group(ctx, &g.name)?.map(|why| format!("group {} was not deleted: {why}", g.name)));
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
            self.revert_sudo(sys, key, g);
        }
        if let Some(old) = g.renamed_from.as_ref().filter(|old| **old != g.name) {
            if local_group(sys, old).is_some() || nss_name(sys, "group", old).is_some() {
                return Ok(Some(format!("group {} was not renamed back to {old}: that group exists", g.name)));
            }
            if let Some(why) = self.rename_group(ctx, &g.name, old)? {
                return Ok(Some(format!("group {} was not renamed back to {old}: {why}", g.name)));
            }
        }
        Ok(None)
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

/// Whether an `/etc/shadow` account expiry (days since 1970, `""`: never) is
/// today or earlier: the account cannot log in.
pub(crate) fn is_expired(expire: &str) -> bool {
    let Ok(day) = expire.trim().parse::<i64>() else { return false };
    let today = (chrono::Local::now().date_naive() - chrono::NaiveDate::from_ymd_opt(1970, 1, 1).expect("valid date")).num_days();
    (0..=today).contains(&day)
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

    fn same_target(&self, ctx: &CseCtx, pi: &PrefItem, record: &Record) -> bool {
        let sys = ctx.sys;
        match item_type(&pi.item.tag, &pi.item.clsid) {
            Some("User") => {
                let (Some(u), Ok(Ok(name))) = (&record.user, self.user_target(&pi.item)) else { return true };
                let same = if u.target.is_empty() { u.name == name || u.renamed_from.as_deref() == Some(name.as_str()) } else { u.target == name };
                same && u.uid.is_none_or(|uid| local_user(sys, &u.name).is_none_or(|e| e.uid == uid))
            }
            Some(_) => {
                let (Some(g), Ok(Ok((name, builtin)))) = (&record.group, self.group_target(&pi.item)) else { return true };
                let same = if g.target.is_empty() {
                    g.name == name || g.renamed_from.as_deref() == Some(name.as_str())
                } else {
                    g.target == Self::group_key(&pi.item, &name, builtin)
                };
                same && g.gid.is_none_or(|gid| local_group(sys, &g.name).is_none_or(|e| e.gid == gid))
            }
            None => true,
        }
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut Record) -> Result<Option<String>> {
        match item_type(&pi.item.tag, &pi.item.clsid) {
            Some("User") => self.apply_user(ctx, pi, record),
            Some(_) => self.apply_group(ctx, pi, record),
            None => Ok(Some(format!("<{}> is not a Local Users and Groups item", pi.item.tag))),
        }
    }

    fn revert(&mut self, ctx: &mut CseCtx, key: &str, record: &Record) -> Result<Option<String>> {
        if let Some(u) = &record.user {
            if let Some(why) = self.revert_user(ctx, u)? {
                return Ok(Some(why));
            }
        }
        if let Some(g) = &record.group {
            return self.revert_group(ctx, key, g);
        }
        Ok(None)
    }

    fn finish(&mut self, ctx: &mut CseCtx) -> Vec<(String, Unfinished)> {
        let sys = ctx.sys;
        let mut out = Vec::new();
        let mut plans = std::mem::take(&mut self.plans);
        let admin_plan = self.admin.as_ref().and_then(|a| plans.remove(a));
        for (group, plan) in &plans {
            if let Err(e) = self.write_members(ctx, group, plan, true, true) {
                out.extend(plan.keys.iter().map(|k| (k.clone(), Unfinished::Failed(format!("group {group}: {e:#}")))));
            }
        }
        let mut sudo_plan = self.sudo.take();
        let Some(admin) = self.admin.clone().filter(|_| admin_plan.is_some() || sudo_plan.is_some()) else { return out };
        let live = local_group(sys, &admin).map(|g| g.members).unwrap_or_default();
        // Only the sudo groups change: the members, unchanged, still count for the rail below.
        let mut plan = admin_plan.unwrap_or_else(|| Plan::new(live.clone()));

        // Never leave the administrators group with nobody in it (root aside),
        // counting what it will hold once written: the members now, plus the
        // additions, minus the removals; and the sudo groups if sudo reads them.
        fn humans<'a>(m: impl Iterator<Item = &'a String>) -> usize {
            m.filter(|m| m.as_str() != "root").count()
        }
        let removed = |p: &Plan, m: &String| p.original.contains(m) && !p.current.contains(m);
        let after_members = humans(live.iter().filter(|m| !removed(&plan, m)).chain(plan.current.iter().filter(|m| !live.contains(m))));
        let sudo_now = self.sudo_count(sys, None);
        let sudo_after = self.sudo_count(sys, sudo_plan.as_ref().map(|s| s.current.as_slice()));
        // Removals that only revert items (no item applying removes anything) go back
        // to the group as it was: allowed if it had no member before the
        // preferences (or Restricted Groups) added theirs.
        let reverting_only = plan.removed_by.iter().chain(sudo_plan.iter().flat_map(|s| s.removed_by.iter())).all(|(_, k)| k.ends_with("#revert"));
        let added_by_lgp = match preference_members(ctx.state, &admin) {
            Ok((added, _)) => added,
            Err(e) => {
                let keys = plan.keys.iter().chain(sudo_plan.iter().flat_map(|s| s.keys.iter()));
                out.extend(keys.map(|k| (k.clone(), Unfinished::Failed(format!("group {admin}: {e:#}")))));
                return out;
            }
        };
        let empty_before = humans(live.iter().filter(|m| !added_by_lgp.contains(*m) && !self.overrides.added(&admin, m))) == 0;
        if after_members + sudo_after == 0 && humans(live.iter()) + sudo_now > 0 && !(reverting_only && empty_before) {
            let mut keys = plan.keep_all();
            if let Some(s) = &mut sudo_plan {
                keys.extend(s.keep_all());
            }
            if reverting_only {
                // Kept for good: said once, and the removal is not tried again.
                ctx.warnings.push(format!(
                    "group {admin}: what removed items added stays: removing it would leave nobody with administrator rights; lgp no longer removes it"
                ));
            } else {
                let why = format!(
                    "refused to remove every member of the administrators group {admin}: nobody would be left with administrator rights; its members were kept"
                );
                if keys.is_empty() {
                    ctx.warnings.push(why.clone());
                }
                out.extend(keys.into_iter().map(|k| (k, Unfinished::Refused(why.clone()))));
            }
        }

        let keys: Vec<String> = plan.keys.iter().chain(sudo_plan.iter().flat_map(|s| s.keys.iter())).cloned().collect();
        let fail = |e: anyhow::Error, out: &mut Vec<(String, Unfinished)>| {
            out.extend(keys.iter().map(|k| (k.clone(), Unfinished::Failed(format!("group {admin}: {e:#}")))))
        };
        // Additions, then the sudo groups, then removals: the members that stay are never touched.
        if let Err(e) = self.write_members(ctx, &admin, &plan, true, false) {
            fail(e, &mut out);
            return out;
        }
        if let Some(s) = &sudo_plan {
            match self.write_sudo(ctx, s) {
                Ok(None) => {}
                Ok(Some(why)) => {
                    // The removals may have counted on these sudo rights: none is made.
                    let mut refused: BTreeSet<String> = s.keys.iter().cloned().collect();
                    refused.extend(plan.removed_by.iter().map(|(_, k)| k.clone()));
                    out.extend(refused.into_iter().map(|k| (k, Unfinished::Refused(why.clone()))));
                    return out;
                }
                Err(e) => {
                    fail(e, &mut out);
                    return out;
                }
            }
        }
        if let Err(e) = self.write_members(ctx, &admin, &plan, false, true) {
            fail(e, &mut out);
        }
        out
    }
}

#[cfg(test)]
mod tests;
