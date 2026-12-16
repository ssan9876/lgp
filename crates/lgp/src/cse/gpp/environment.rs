//! Environment preferences (Preferences > Windows Settings > Environment):
//! `<Machine|User>/Preferences/EnvironmentVariables/EnvironmentVariables.xml`.
//! CSE `{0E28E245-9368-4853-AD84-6DA3BA35BB75}`, GPMC tool extension
//! `{35141B6B-498A-4CC7-AD59-CEF93D89B2CE}`.
//!
//! Like the registry `Environment` keys on Windows, lgp keeps the variables
//! preferences set in its state ([`VarMap`], one for the computer and one per
//! user) and every item edits it: Create sets a variable that is not set yet,
//! Update and Replace set it, Delete removes it. **Partial** items
//! (`partial="1"`, for lists such as `PATH`) add or remove one element instead
//! of the whole value (`;` or `:` separate several); elements are joined with
//! `:`. `%NAME%` references in values expand like GPP does ([`super::vars`]),
//! environment variables from the variables lgp sets and `/etc/environment`.
//!
//! **System variables** (Computer Configuration, `user="0"`) are written by the
//! Environment policy's writer ([`crate::cse::environment`]): the same four
//! files, so every new process sees them. That CSE runs after this one; a
//! variable that both set takes the policy's value, as on Windows where policy
//! is applied after preferences. A partial item starts from the variable's
//! value in `/etc/environment` (for `PATH`, systemd's default path when it is
//! not there). Variables set elsewhere (`/etc/environment`, `/etc/profile`)
//! are not edited: deleting one only warns.
//!
//! **User variables** (User Configuration, `user="1"`) are written at logon
//! (the `lgp pam` session hook) and at every background refresh of user policy
//! to `/etc/lgp/user-environment/<uid>.sh`, read by login shells through
//! `/etc/profile.d/lgp-user-environment.sh` and by the user's systemd manager
//! (graphical sessions, user services) through a user environment generator.
//! They override system variables; a user `PATH` is appended to the system one,
//! as on Windows. Non-login PAM sessions (`ssh host command`) do not see them.
//! As on the computer side, the policy's CSE ("User environment variables",
//! [`crate::cse::environment::EnvironmentUser`]) runs after this one and writes
//! the file ([`write_user_file`]): a variable both set takes the policy's value.
//!
//! A user variable in Computer Configuration (the SYSTEM account's on Windows)
//! and a system variable in User Configuration are skipped with a warning.
//! Items without "Remove this item when it is no longer applied" stay set
//! (tattooed) until a Delete item removes them; `lgp leave` removes every
//! variable lgp set, since they live only in lgp's own files.

use super::vars::ScopeVars;
use super::{process, Handler, PrefItem};
use crate::cse::environment::valid_var;
use crate::cse::{header, Cse, CseCtx, Outcome, UserInfo};
use crate::state::{DesiredFile, State};
use crate::sys::{sh_quote, Cmd, Sys};
use anyhow::{Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

pub const FILE: &str = "EnvironmentVariables/EnvironmentVariables.xml";
/// State key of the variables preferences set (`gpp-environment-vars`, or
/// `gpp-environment-vars:<user>`).
pub const VARS_KEY: &str = "gpp-environment-vars";
/// systemd's default `PATH`: the base of a partial `PATH` item when `/etc/environment` has none.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Per-user variable files, `<uid>.sh`.
pub const USER_DIR: &str = "/etc/lgp/user-environment";
pub const PROFILE_HOOK: &str = "/etc/profile.d/lgp-user-environment.sh";
pub const GENERATOR_HOOK: &str = "/etc/systemd/user-environment-generators/90-lgp-user-environment";

pub fn vars_key(user: Option<&str>) -> String {
    match user {
        Some(u) => format!("{VARS_KEY}:{u}"),
        None => VARS_KEY.to_owned(),
    }
}

/// A variable as preferences left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Value {
    /// The whole value.
    Set(String),
    /// Only elements, added to and removed from the variable's base value.
    Elements {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
}

pub type VarMap = BTreeMap<String, Value>;

/// What an item changed, to revert it exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRecord {
    /// The variable.
    pub name: String,
    /// A whole-value item: `before` holds the variable as it was before the item first set it.
    #[serde(default)]
    pub captured: bool,
    #[serde(default)]
    pub before: Option<Value>,
    /// A partial item: the elements it added that were not there, and the ones it removed.
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
}

/// `NAME`'s value in `/etc/environment` (pam_env's format: `NAME=value`, optionally quoted).
pub fn etc_environment(sys: &Sys, name: &str) -> Option<String> {
    let text = sys.read_string_opt("/etc/environment").ok().flatten()?;
    text.lines().rev().find_map(|l| {
        let l = l.trim();
        let l = l.strip_prefix("export ").unwrap_or(l);
        let v = l.strip_prefix(name)?.strip_prefix('=')?;
        let v = v.trim();
        Some(v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v).to_owned())
    })
}

fn split_elements(v: &str) -> Vec<String> {
    v.split([':', ';']).map(str::trim).filter(|e| !e.is_empty()).map(str::to_owned).collect()
}

/// The base elements of a partial variable: none for user variables (a
/// user's own value), `/etc/environment` (or the default `PATH`) for system ones.
fn base_elements(sys: &Sys, scope: Scope, name: &str) -> Vec<String> {
    if scope == Scope::User {
        return Vec::new();
    }
    let base = etc_environment(sys, name).or_else(|| (name == "PATH").then(|| DEFAULT_PATH.to_owned()));
    base.map(|b| split_elements(&b)).unwrap_or_default()
}

/// The value a variable ends up with, or `None` when it is empty (never written).
pub fn effective(value: &Value, base: &[String]) -> Option<String> {
    let v = match value {
        Value::Set(v) => v.clone(),
        Value::Elements { add, remove } => {
            let mut els: Vec<String> = base.iter().filter(|e| !remove.contains(e)).cloned().collect();
            for a in add {
                if !els.contains(a) {
                    els.push(a.clone());
                }
            }
            els.join(":")
        }
    };
    (!v.is_empty()).then_some(v)
}

/// The system variables preferences set, with their values: what the
/// Environment CSE writes before the policy's own variables.
pub fn system_variables(sys: &Sys, state: &State) -> Result<Vec<(String, String)>> {
    let map: VarMap = state.cse_get(VARS_KEY)?;
    Ok(map
        .iter()
        .filter(|(k, _)| unsafe_system_variable(k).is_none())
        .filter_map(|(k, v)| effective(v, &base_elements(sys, Scope::Machine, k)).map(|v| (k.clone(), v)))
        .collect())
}

/// Variables that change how programs load libraries or how shells and
/// interpreters start: as system variables they would reach root's PAM
/// sessions and every service (`DefaultEnvironment`). Windows has no
/// counterpart, so a system variable item for one is refused.
pub const UNSAFE_SYSTEM_VARIABLES: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "IFS",
    "GLOBIGNORE",
    "CDPATH",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "LOCPATH",
    "MALLOC_TRACE",
    "NIS_PATH",
    "NLSPATH",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "TZDIR",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PERL5LIB",
    "PERL5OPT",
    "PERLLIB",
    "RUBYLIB",
    "RUBYOPT",
    "NODE_OPTIONS",
    "NODE_PATH",
    "KRB5_CONFIG",
    "KRB5CCNAME",
    "KRB5_KTNAME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Why `name` may not be a system variable (see [`UNSAFE_SYSTEM_VARIABLES`]; also `LD_*`, `BASH_FUNC_*`).
pub fn unsafe_system_variable(name: &str) -> Option<String> {
    let n = name.to_ascii_uppercase();
    (n.starts_with("LD_") || n.starts_with("BASH_FUNC_") || UNSAFE_SYSTEM_VARIABLES.contains(&n.as_str())).then(|| {
        format!(
            "refused: {name} changes how programs load libraries or start; as a system variable it would reach root's sessions and services, so lgp does not set it"
        )
    })
}

fn add_element(map: &mut VarMap, name: &str, e: &str, base: &[String]) -> bool {
    match map.get_mut(name) {
        Some(Value::Set(v)) => {
            let mut els = split_elements(v);
            if els.iter().any(|x| x == e) {
                return false;
            }
            els.push(e.to_owned());
            *v = els.join(":");
            true
        }
        Some(Value::Elements { add, remove }) => {
            let was_removed = remove.iter().any(|x| x == e);
            remove.retain(|x| x != e);
            if was_removed {
                if !base.iter().any(|x| x == e) && !add.iter().any(|x| x == e) {
                    add.push(e.to_owned());
                }
                return true;
            }
            if base.iter().any(|x| x == e) || add.iter().any(|x| x == e) {
                return false;
            }
            add.push(e.to_owned());
            true
        }
        None => {
            if base.iter().any(|x| x == e) {
                return false;
            }
            map.insert(name.to_owned(), Value::Elements { add: vec![e.to_owned()], remove: Vec::new() });
            true
        }
    }
}

/// Removes element `e`; with `from_base`, also from the base value. Returns whether it was there.
fn remove_element(map: &mut VarMap, name: &str, e: &str, base: &[String], from_base: bool) -> bool {
    match map.get_mut(name) {
        Some(Value::Set(v)) => {
            let els = split_elements(v);
            if !els.iter().any(|x| x == e) {
                return false;
            }
            *v = els.into_iter().filter(|x| x != e).collect::<Vec<_>>().join(":");
            true
        }
        Some(Value::Elements { add, remove }) => {
            let had = add.iter().any(|x| x == e);
            add.retain(|x| x != e);
            if had {
                return true;
            }
            if from_base && base.iter().any(|x| x == e) && !remove.iter().any(|x| x == e) {
                remove.push(e.to_owned());
                return true;
            }
            false
        }
        None => {
            if from_base && base.iter().any(|x| x == e) {
                map.insert(name.to_owned(), Value::Elements { add: Vec::new(), remove: vec![e.to_owned()] });
                return true;
            }
            false
        }
    }
}

struct Env {
    scope: Scope,
    vars: ScopeVars,
    key: String,
}

impl Env {
    fn new(ctx: &CseCtx, scope: Scope) -> Self {
        Env { scope, vars: ScopeVars::new(ctx, scope), key: vars_key(ctx.user.filter(|_| scope == Scope::User).map(|u| u.name.as_str())) }
    }

    /// The variables preferences set, which `%NAME%` reads: the user's, then the computer's.
    fn maps(&self, ctx: &CseCtx) -> Result<Vec<VarMap>> {
        let mut maps: Vec<VarMap> = vec![ctx.state.cse_get(&self.key)?];
        if self.scope == Scope::User {
            maps.push(ctx.state.cse_get(VARS_KEY)?);
        }
        Ok(maps)
    }

    /// `%NAME%` of an environment variable: what preferences set (`maps`, from
    /// [`Env::maps`]), then `/etc/environment`.
    fn lookup(&self, ctx: &CseCtx, maps: &[VarMap], name: &str) -> Option<String> {
        for (i, m) in maps.iter().enumerate() {
            let scope = if i == 0 { self.scope } else { Scope::Machine };
            if let Some(v) = m.get(name).and_then(|v| effective(v, &base_elements(ctx.sys, scope, name))) {
                return Some(v);
            }
        }
        etc_environment(ctx.sys, name).or_else(|| (name == "PATH").then(|| DEFAULT_PATH.to_owned()))
    }
}

fn printable(v: &str) -> bool {
    !v.chars().any(|c| c.is_control() && c != '\t')
}

impl Handler for Env {
    type Record = EnvRecord;

    fn kind(&self, _item: &Item) -> String {
        "Environment variable".into()
    }

    fn same_target(&self, _ctx: &CseCtx, pi: &PrefItem, record: &EnvRecord) -> bool {
        record.name.is_empty() || record.name == pi.item.prop("name").trim()
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut EnvRecord) -> Result<Option<String>> {
        let item = &pi.item;
        let name = item.prop("name").trim().to_owned();
        if !valid_var(&name) {
            return Ok(Some(format!("{name:?} is not a valid variable name; skipped")));
        }
        if self.scope == Scope::Machine {
            if let Some(why) = unsafe_system_variable(&name) {
                return Ok(Some(why));
            }
        }
        let user_var = item.prop_bool("user");
        match (self.scope, user_var) {
            (Scope::Machine, true) => {
                return Ok(Some(
                    "a user variable in Computer Configuration belongs to the SYSTEM account on Windows; lgp sets only system variables from Computer Configuration (use User Configuration for user variables); skipped".into(),
                ))
            }
            (Scope::User, false) => {
                return Ok(Some("a system variable in User Configuration: lgp sets system variables from Computer Configuration only; skipped".into()))
            }
            _ => {}
        }
        let maps = self.maps(ctx)?;
        let expanded = match self.vars.expand(item.prop("value"), &|n| self.lookup(ctx, &maps, n)) {
            Ok(e) => e,
            Err(why) => return Ok(Some(format!("{why}; skipped"))),
        };
        for n in &expanded.unresolved {
            ctx.warnings.push(format!("{name}: %{n}% is not a variable lgp knows; it is kept as it is"));
        }
        let value = expanded.text;
        if !printable(&value) {
            return Ok(Some("the value contains a control character (a line break?); skipped".into()));
        }
        record.name = name.clone();
        let mut map: VarMap = ctx.state.cse_get(&self.key)?;
        let base = base_elements(ctx.sys, self.scope, &name);
        if item.prop_bool("partial") {
            let elements = split_elements(&value);
            if elements.is_empty() && item.action != Action::Delete {
                return Ok(Some("a partial item without a value; skipped".into()));
            }
            for e in &elements {
                if item.action == Action::Delete {
                    if remove_element(&mut map, &name, e, &base, true) && !record.added.contains(e) && !record.removed.contains(e) {
                        record.removed.push(e.clone());
                    }
                    record.added.retain(|x| x != e);
                } else {
                    if add_element(&mut map, &name, e, &base) && !record.removed.contains(e) && !record.added.contains(e) {
                        record.added.push(e.clone());
                    }
                    record.removed.retain(|x| x != e);
                }
            }
        } else {
            if !record.captured {
                record.before = map.get(&name).cloned();
                record.captured = true;
            }
            match item.action {
                Action::Create => {
                    let exists = map.contains_key(&name) || (self.scope == Scope::Machine && etc_environment(ctx.sys, &name).is_some());
                    if !exists {
                        map.insert(name.clone(), Value::Set(value));
                    }
                }
                Action::Update | Action::Replace => {
                    map.insert(name.clone(), Value::Set(value));
                }
                Action::Delete => {
                    map.remove(&name);
                    if self.scope == Scope::Machine && etc_environment(ctx.sys, &name).is_some() {
                        ctx.warnings.push(format!("{name} is also set in /etc/environment, which lgp does not change: it stays set there"));
                    }
                }
            }
        }
        save(ctx, &self.key, &map);
        Ok(None)
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &EnvRecord) -> Result<Option<String>> {
        let mut map: VarMap = ctx.state.cse_get(&self.key)?;
        let name = record.name.as_str();
        if name.is_empty() {
            return Ok(None);
        }
        let base = base_elements(ctx.sys, self.scope, name);
        if record.captured {
            match &record.before {
                Some(v) => {
                    map.insert(name.to_owned(), v.clone());
                }
                None => {
                    map.remove(name);
                }
            }
        }
        for e in &record.added {
            remove_element(&mut map, name, e, &base, false);
        }
        for e in &record.removed {
            add_element(&mut map, name, e, &base);
        }
        save(ctx, &self.key, &map);
        Ok(None)
    }
}

fn save(ctx: &mut CseCtx, key: &str, map: &VarMap) {
    let mut map = map.clone();
    map.retain(|_, v| !matches!(v, Value::Elements { add, remove } if add.is_empty() && remove.is_empty()));
    if map.is_empty() {
        ctx.state.cse.remove(key);
    } else {
        ctx.state.cse_set(key, &map);
    }
}

/// Computer Configuration > Preferences > Windows Settings > Environment.
pub struct EnvironmentPrefs;

impl Cse for EnvironmentPrefs {
    fn id(&self) -> &'static str {
        "gpp-environment"
    }
    fn name(&self) -> &'static str {
        "Environment Variables (preferences)"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut h = Env::new(ctx, Scope::Machine);
        let outcome = process(ctx, Scope::Machine, FILE, &mut h);
        if ctx.target.leaving {
            // lgp leave: the variables live only in lgp's files, which go with it.
            ctx.state.cse.remove(VARS_KEY);
        }
        // The Environment CSE, which runs next, writes them.
        outcome
    }
}

/// User Configuration > Preferences > Windows Settings > Environment.
pub struct EnvironmentPrefsUser;

impl Cse for EnvironmentPrefsUser {
    fn id(&self) -> &'static str {
        "gpp-environment-user"
    }
    fn name(&self) -> &'static str {
        "Environment Variables (user preferences)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::NotApplicable("no user".into()));
        };
        // uid 0: root, or (lgp leave) a user that cannot be resolved; leave
        // still removes the user's file, which the state names.
        if (user.uid == 0 || user.name.chars().any(char::is_control)) && !ctx.target.leaving {
            return Ok(Outcome::NotApplicable("no user environment variables for root".into()));
        }
        let mut h = Env::new(ctx, Scope::User);
        let outcome = process(ctx, Scope::User, FILE, &mut h);
        if ctx.target.leaving {
            ctx.state.cse.remove(&h.key);
        }
        // An empty user variable is no variable: the map holds exactly what the file sets.
        let mut map: VarMap = ctx.state.cse_get(&h.key)?;
        map.retain(|_, v| effective(v, &[]).is_some());
        save(ctx, &h.key, &map);
        // The user Environment policy's CSE, which runs next, writes them with its own.
        outcome
    }
}

/// Writes the user's variable file: the variables User Configuration
/// preferences left in the state, then `policy`'s (User Configuration >
/// Linux > Environment), which win for a variable both set, as on Windows
/// where policy is applied after preferences. Run by
/// [`crate::cse::environment::EnvironmentUser`], after
/// [`EnvironmentPrefsUser`]; `ctx.owner` keeps the names it wrote, to unset
/// them in the user's manager when they go.
pub fn write_user_file(ctx: &mut CseCtx, user: &UserInfo, policy: &[(String, String)]) -> Result<()> {
    let map: VarMap = ctx.state.cse_get(&vars_key(Some(&user.name)))?;
    let mut vars: Vec<(String, String)> = Vec::new();
    for (k, v) in map.iter().filter_map(|(k, v)| effective(v, &[]).map(|v| (k.clone(), v))) {
        if policy.iter().any(|(p, _)| *p == k) {
            ctx.warnings.push(format!("{k} is set by an Environment preference item and by policy: the policy's value is used"));
        } else {
            vars.push((k, v));
        }
    }
    vars.extend(policy.iter().cloned());
    // lgp 0.1.0-alpha.4 wrote the file from the preferences' CSE: it is this CSE's
    // now. So is the uid's file when another name holds it (a renamed account, a
    // uid given to someone else): it is rewritten or removed below.
    let old_owner = format!("{}:{}", EnvironmentPrefsUser.id(), user.name);
    let path = user_file(user.uid);
    let writers = [EnvironmentPrefsUser.id(), "environment-user"];
    let of_uid = |p: &str, o: &str| p == path && writers.iter().any(|w| o.strip_prefix(w).is_some_and(|r| r.is_empty() || r.starts_with(':')));
    for (p, m) in ctx.state.files.iter_mut() {
        if m.owner != ctx.owner && ((m.owner == old_owner && p.starts_with(USER_DIR)) || (user.uid != 0 && of_uid(p, &m.owner))) {
            m.owner = ctx.owner.clone();
        }
    }
    let mut before: Vec<String> = ctx.state.cse_get(&ctx.owner)?;
    if before.is_empty() && ctx.state.files.get(&path).is_some_and(|m| m.owner == ctx.owner) {
        // A file taken over: the names it lists, which the user's manager may have.
        before = listed_vars(ctx.sys, &path);
    }
    let desired = if vars.is_empty() || user.uid == 0 { Vec::new() } else { vec![DesiredFile::new(&path, user_script(&user.name, &vars), 0o600)] };
    // The user owns their file (so the hooks, running as the user, can read
    // it): never read one that is not a small regular file, nor keep one
    // lgp does not manage (a uid used before).
    let mut check: Vec<String> = ctx.state.owned_by(&ctx.owner);
    check.extend(desired.iter().map(|d| d.path.clone()));
    for p in check.iter().filter(|p| p.starts_with(USER_DIR)) {
        let managed = ctx.state.files.get(p.as_str()).is_some_and(|m| m.owner == ctx.owner);
        if let Ok(m) = std::fs::symlink_metadata(ctx.sys.path(p)) {
            if !m.is_file() || m.len() > MAX_USER_FILE || !managed {
                ctx.sys.remove_file(p)?;
            }
        }
    }
    let written = ctx.sync_files(&desired);
    if written.is_ok() && !desired.is_empty() {
        give_to(ctx.sys, &path, user.uid, user.gid)?;
    }
    hooks(ctx)?;
    let names: Vec<String> = if desired.is_empty() { Vec::new() } else { vars.iter().map(|(k, _)| k.clone()).collect() };
    if written.as_ref().is_ok_and(|changed| *changed) && user.uid != 0 {
        let removed: Vec<String> = before.into_iter().filter(|k| k != "PATH" && !names.contains(k)).collect();
        refresh_manager(ctx, user, &removed);
    }
    if written.is_ok() {
        if names.is_empty() {
            ctx.state.cse.remove(&ctx.owner);
        } else {
            ctx.state.cse_set(&ctx.owner, &names);
        }
    }
    written?;
    Ok(())
}

/// Best effort: the user's running systemd manager (started by pam_systemd
/// before lgp's session hook wrote the file, at the first logon) re-runs its
/// environment generators (`daemon-reload` does; seen on systemd 259, and the
/// lab checks 252 and 255), so graphical sessions and user services see the
/// change now. Variables that are gone are unset first, in case a manager keeps
/// what an earlier run of the generator printed.
///
/// `systemctl` runs with the user's ids through setpriv, which opens no PAM
/// session, on the manager's own socket in `/run/user/<uid>`. Not `systemctl
/// --user -M <uid>@`: systemd reaches the manager that way through a
/// `systemd-stdio-bridge` started with PAM service `login`, a logon that lgp's
/// session hook took for the user's: it waited for the refresh lock this
/// refresh holds (15 s more for every logon and background user refresh that
/// changed the file), started the logon scripts again, and the daemon ran the
/// logoff work when the bridge ended (soak lab, docs/LAB.md "Soak").
fn refresh_manager(ctx: &mut CseCtx, user: &UserInfo, removed: &[String]) {
    let uid = user.uid;
    let runtime = format!("/run/user/{uid}");
    if !ctx.sys.exists(format!("{runtime}/systemd")) || !ctx.sys.have("systemctl") {
        return;
    }
    if !ctx.sys.have("setpriv") {
        ctx.warnings.push(
            "the user's systemd manager (graphical session, user services) gets the new variables at the next logon: setpriv (util-linux) is not installed"
                .into(),
        );
        return;
    }
    let systemctl = || {
        Cmd::new("setpriv")
            .args([format!("--reuid={uid}"), format!("--regid={}", user.gid), "--clear-groups".into(), "systemctl".into(), "--user".into()])
            .clean_env()
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={runtime}/bus"))
            .timeout_secs(30)
    };
    let mut result = Ok(());
    if !removed.is_empty() {
        result = ctx.sys.exec_ok(systemctl().arg("unset-environment").args(removed.iter().map(String::as_str))).map(|_| ());
    }
    if result.is_ok() {
        result = ctx.sys.exec_ok(systemctl().arg("daemon-reload")).map(|_| ());
    }
    if let Err(e) = result {
        ctx.warnings.push(format!("the user's systemd manager (graphical session, user services) gets the new variables at the next logon: {e:#}"));
    }
}

/// The variables a user's file lists (`_lgp_vars='A B'`), read only when it
/// is a small regular file.
fn listed_vars(sys: &Sys, path: &str) -> Vec<String> {
    let small = std::fs::symlink_metadata(sys.path(path)).is_ok_and(|m| m.is_file() && m.len() <= MAX_USER_FILE);
    let text = if small { sys.read_string_opt(path).ok().flatten().unwrap_or_default() } else { String::new() };
    let list = text.lines().find_map(|l| l.strip_prefix("_lgp_vars=")).unwrap_or_default().trim_matches('\'');
    list.split_whitespace().filter(|n| crate::cse::environment::valid_var(n)).map(str::to_owned).collect()
}

pub fn user_file(uid: u32) -> String {
    format!("{USER_DIR}/{uid}.sh")
}

/// The most a user's variable file may hold before lgp reads it.
pub const MAX_USER_FILE: u64 = 64 * 1024;

/// Makes the user own their file (mode 0600, set by the writer): only they
/// read it. In lgp's own folder, so the name cannot be swapped; `lchown` does
/// not follow a link. Only as root on the real system.
fn give_to(sys: &Sys, path: &str, uid: u32, gid: u32) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if sys.dry_run || !sys.is_real_root() || unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let real = sys.path(path);
    let m = std::fs::symlink_metadata(&real)?;
    if m.is_file() && (m.uid(), m.gid()) != (uid, gid) {
        std::os::unix::fs::lchown(&real, Some(uid), Some(gid)).with_context(|| format!("cannot give {path} to uid {uid}"))?;
    }
    Ok(())
}

/// The user's variables as sh: sourced by the profile hook and the generator.
/// `_lgp_vars` lists them for the generator.
fn user_script(user: &str, vars: &[(String, String)]) -> String {
    let mut s = header("#", &format!("environment variables of user {user} (User Configuration > Preferences)"));
    // The hooks read the file only for this user (a uid used again by someone else is not).
    s.push_str(&format!("{USER_MARK}{user}\n"));
    let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
    s.push_str(&format!("_lgp_vars={}\n", sh_quote(&names.join(" "))));
    for (k, v) in vars {
        if k == "PATH" {
            // Appended to the system PATH, as Windows does with a user Path, each
            // element only when PATH does not have it yet (a .bashrc may add ~/bin
            // too; the generator runs again on every reload).
            let mut seen = Vec::new();
            for e in split_elements(v) {
                if seen.contains(&e) {
                    continue;
                }
                let q = sh_quote(&e);
                s.push_str(&format!("case \":${{PATH-}}:\" in *:{q}:*) ;; *) PATH=\"${{PATH:+$PATH:}}\"{q} ;; esac\n"));
                seen.push(e);
            }
            s.push_str("export PATH\n");
        } else {
            s.push_str(&format!("export {k}={}\n", sh_quote(v)));
        }
    }
    s
}

/// The line naming the user in their file.
const USER_MARK: &str = "# lgp-user: ";

/// sh: true when `$var` is the running user's file: theirs (`-O`) and naming them.
fn file_check(var: &str) -> String {
    format!("[ -r \"${var}\" ] && [ -O \"${var}\" ] && grep -Fqx \"{USER_MARK}$(id -un)\" \"${var}\"")
}

fn profile_hook() -> String {
    format!(
        "{}_lgp_env=\"{USER_DIR}/$(id -u).sh\"\nif {}; then . \"$_lgp_env\"; fi\nunset _lgp_env _lgp_vars\n",
        header("#", "user environment variables from User Configuration > Preferences"),
        file_check("_lgp_env")
    )
}

/// The user environment generator: prints `NAME="value"` lines. systemd reads
/// a generator's output as an environment file without expanding variables
/// (`load_env_file_pairs`; only `environment.d` files are expanded, which is
/// why the Environment policy writes `$$` there): inside double quotes `\`,
/// `"`, `` ` `` and `$` are escaped with a backslash and read back literally.
fn generator_hook() -> String {
    format!(
        "#!/bin/sh\n{}f=\"{USER_DIR}/$(id -u).sh\"\n{} || exit 0\n. \"$f\"\nfor v in $_lgp_vars; do\n  eval \"x=\\${{$v}}\"\n  printf '%s=\"%s\"\\n' \"$v\" \"$(printf '%s' \"$x\" | sed 's/[\\\\\"`$]/\\\\&/g')\"\ndone\nexit 0\n",
        header("#", "user environment variables from User Configuration > Preferences, for the user's systemd manager"),
        file_check("f")
    )
}

/// Installs the hooks while some user has a variable file, removes them after the last one.
fn hooks(ctx: &mut CseCtx) -> Result<()> {
    let sys = ctx.sys;
    let any = std::fs::read_dir(sys.path(USER_DIR)).map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().ends_with(".sh"))).unwrap_or(false);
    for (path, content, mode) in [(PROFILE_HOOK, profile_hook(), 0o644), (GENERATOR_HOOK, generator_hook(), 0o755)] {
        let current = sys.read_opt(path)?;
        if any && current.as_deref() != Some(content.as_bytes()) {
            sys.write_file(path, content.as_bytes(), mode)?;
            ctx.changes.push(format!("wrote {path}"));
        } else if !any && current.is_some() {
            sys.remove_file(path)?;
            ctx.changes.push(format!("removed {path}"));
        }
    }
    if !any && !sys.dry_run {
        let _ = std::fs::remove_dir(sys.path(USER_DIR));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::environment::{Environment, ENVIRONMENT_D, PAM_ENV_FILE, PROFILE, SYSTEMD_CONF};
    use crate::cse::gpp::vars::testing::{gpo, jdoe};
    use crate::cse::gpp::{ItemOutcome, Records};
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    fn var(uid: &str, name: &str, value: &str, action: &str, extra: &str, props: &str) -> String {
        let image = match action {
            "C" => 0,
            "R" => 1,
            "U" => 2,
            _ => 3,
        };
        format!(
            r#"<EnvironmentVariable clsid="{{78570023-8373-4a19-BA80-2F150738EA19}}" name="{name}" status="{name} = {value}" image="{image}" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {extra}><Properties action="{action}" name="{name}" value="{value}" {props}/></EnvironmentVariable>"#
        )
    }

    fn vars_xml(items: &[String]) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<EnvironmentVariables clsid=\"{{BF141A63-327B-438a-B9BF-2C188F13B7AD}}\">{}</EnvironmentVariables>",
            items.concat()
        )
    }

    const SYS: &str = r#"user="0" partial="0""#;
    const PARTIAL: &str = r#"user="0" partial="1""#;
    const RP: &str = r#"removePolicy="1""#;

    fn run(h: &mut Harness) -> Vec<crate::cse::CseResult> {
        vec![h.run(&EnvironmentPrefs), h.run(&Environment)]
    }

    /// The user's preferences, then the user Environment policy's CSE, which writes the file.
    fn run_user(h: &mut Harness, u: &UserInfo) -> [crate::cse::CseResult; 2] {
        [h.run_with(&EnvironmentPrefsUser, None, Some(u)), h.run_with(&crate::cse::environment::EnvironmentUser, None, Some(u))]
    }

    fn user_vars(h: &Harness) -> Vec<String> {
        h.file("/etc/lgp/user-environment/1500.sh").unwrap_or_default().lines().filter(|l| l.starts_with("export ")).map(str::to_owned).collect()
    }

    /// The user policy and preferences share the user's file; the policy wins.
    #[test]
    fn user_policy_wins_over_user_preferences() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        install(&h.sys, "setpriv");
        std::fs::create_dir_all(h.sys.path("/run/user/1500/systemd")).unwrap();
        let u = jdoe();
        h.enable("UserEnvironmentVariables", &[("Variables", Val::Pairs(&[("EDITOR", "nano"), ("ACME_MODE", "policy $x"), ("1BAD", "x")]))]);
        gpo(
            &mut h,
            "G",
            "User",
            FILE,
            &vars_xml(&[var("1", "EDITOR", "vim", "U", RP, r#"user="1" partial="0""#), var("2", "PAGER", "less", "U", RP, r#"user="1" partial="0""#)]),
        );
        let [prefs, policy] = run_user(&mut h, &u);
        assert_eq!(prefs.status, CseStatus::Ok);
        assert_eq!(policy.status, CseStatus::Ok, "{:?}", policy.detail);
        assert_eq!(user_vars(&h), ["export PAGER='less'", "export ACME_MODE='policy $x'", "export EDITOR='nano'"]);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").unwrap().contains("_lgp_vars='PAGER ACME_MODE EDITOR'\n"));
        assert_eq!(policy.warnings.len(), 2, "{:?}", policy.warnings);
        assert!(policy.warnings.iter().any(|w| w.starts_with("EDITOR is set by an Environment preference item and by policy")), "{:?}", policy.warnings);
        assert!(policy.warnings.iter().any(|w| w.contains("\"1BAD\"")));
        assert!(h.file(PROFILE_HOOK).is_some());

        // The policy goes: the preference's value is back, the policy's own variable unset in the manager.
        h.clear();
        let [_, policy] = run_user(&mut h, &u);
        assert!(policy.warnings.is_empty(), "{:?}", policy.warnings);
        assert_eq!(user_vars(&h), ["export EDITOR='vim'", "export PAGER='less'"]);
        assert!(h.fake.ran("setpriv --reuid=1500 --regid=1500 --clear-groups systemctl --user unset-environment ACME_MODE"), "{:?}", h.fake.commands());

        // Both go: no file, no hooks, nothing left in the state.
        h.gpo_dirs.clear();
        run_user(&mut h, &u);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").is_none() && h.file(PROFILE_HOOK).is_none());
        assert!(h.state.files.is_empty(), "{:?}", h.state.files);
        assert!(h.state.cse.keys().all(|k| !k.starts_with("environment-user") && !k.starts_with(VARS_KEY)), "{:?}", h.state.cse.keys());
    }

    /// lgp 0.1.0-alpha.4 wrote the user's file from the preferences' CSE.
    #[test]
    fn a_file_written_by_the_preferences_cse_is_taken_over() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        install(&h.sys, "setpriv");
        std::fs::create_dir_all(h.sys.path("/run/user/1500/systemd")).unwrap();
        let u = jdoe();
        h.put("/etc/lgp/user-environment/1500.sh", "# lgp-user: jdoe\n_lgp_vars='EDITOR PAGER'\nexport EDITOR='vim'\nexport PAGER='less'\n");
        h.state.files.insert("/etc/lgp/user-environment/1500.sh".into(), crate::state::ManagedFile { owner: "gpp-environment-user:jdoe".into(), backup: None });
        h.enable("UserEnvironmentVariables", &[("Variables", Val::Pairs(&[("EDITOR", "nano")]))]);
        let [_, policy] = run_user(&mut h, &u);
        assert_eq!(policy.status, CseStatus::Ok, "{:?}", policy.detail);
        assert_eq!(user_vars(&h), ["export EDITOR='nano'"]);
        assert_eq!(h.state.files["/etc/lgp/user-environment/1500.sh"].owner, "environment-user");
        // The names the old file listed (no state for them after the upgrade):
        // the one that is gone is taken out of the user's manager.
        assert!(h.fake.ran("setpriv --reuid=1500 --regid=1500 --clear-groups systemctl --user unset-environment PAGER"), "{:?}", h.fake.commands());
    }

    /// A uid that belonged to another name (a renamed account, a reused uid):
    /// the new name takes the uid's file over instead of failing.
    #[test]
    fn a_uid_held_by_another_name_is_taken_over() {
        let mut h = Harness::new();
        let alice = UserInfo { name: "alice".into(), ..jdoe() };
        h.enable("UserEnvironmentVariables", &[("Variables", Val::Pairs(&[("EDITOR", "vim")]))]);
        let env = crate::cse::environment::EnvironmentUser;
        assert_eq!(h.run_owned(&env, Some(&alice), "environment-user:alice").status, CseStatus::Ok);
        let r = h.run_owned(&env, Some(&jdoe()), "environment-user:jdoe");
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").unwrap().contains("# lgp-user: jdoe\n"));
        assert_eq!(h.state.files["/etc/lgp/user-environment/1500.sh"].owner, "environment-user:jdoe");
        // jdoe without user policy: the file alice left goes.
        h.clear();
        h.run_owned(&env, Some(&jdoe()), "environment-user:jdoe");
        assert!(h.file("/etc/lgp/user-environment/1500.sh").is_none() && !h.state.files.contains_key("/etc/lgp/user-environment/1500.sh"));
    }

    fn pam_vars(h: &Harness) -> Vec<String> {
        h.file(PAM_ENV_FILE).unwrap_or_default().lines().filter(|l| !l.starts_with('#')).map(str::to_owned).collect()
    }

    #[test]
    fn system_variables_reach_every_place_the_policy_writes() {
        let mut h = Harness::new();
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("1", "COMPANY", "Acme on %ComputerName%", "U", "", SYS)]));
        let r = run(&mut h);
        assert_eq!(r[0].status, CseStatus::Ok, "{:?}", r[0].detail);
        assert_eq!(r[0].items[0].outcome, ItemOutcome::Applied);
        assert_eq!(pam_vars(&h), vec!["COMPANY=\"Acme on LINUX01\""]);
        assert!(h.file(PROFILE).unwrap().contains("export COMPANY='Acme on LINUX01'\n"));
        assert!(h.file(ENVIRONMENT_D).unwrap().contains("COMPANY=\"Acme on LINUX01\"\n"));
        assert!(h.file(SYSTEMD_CONF).unwrap().contains("DefaultEnvironment=\"COMPANY=Acme on LINUX01\"\n"));

        // Tattooed: the GPO goes, the variable stays (as on Windows).
        h.gpo_dirs.clear();
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["COMPANY=\"Acme on LINUX01\""]);
        let st: Records<EnvRecord> = h.state.cse_get("gpp-environment").unwrap();
        assert!(st.items.is_empty(), "the tattooed item's record is dropped");

        // A Delete item removes it, and with it every file.
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("2", "COMPANY", "", "D", "", SYS)]));
        run(&mut h);
        assert!(h.file(PAM_ENV_FILE).is_none() && h.file(PROFILE).is_none());
        assert!(!h.state.cse.contains_key(VARS_KEY));
    }

    #[test]
    fn gpmc_fixture() {
        let mut h = Harness::new();
        let xml = include_str!("../../../../lgp-core/tests/fixtures/gpp/EnvironmentVariables.xml");
        gpo(&mut h, "Linux Base", "Machine", FILE, xml);
        let r = run(&mut h);
        assert_eq!(r[0].status, CseStatus::Ok, "{:?} {:?}", r[0].detail, r[0].items);
        let o: Vec<_> = r[0].items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped]);
        assert_eq!(pam_vars(&h), vec!["ACME_HOME=\"/var/lib/Acme\"".to_string(), format!("PATH=\"{DEFAULT_PATH}:/opt/acme/bin\"")]);
    }

    #[test]
    fn policy_wins_over_preferences() {
        let mut h = Harness::new();
        h.enable("EnvironmentVariables", &[("Variables", Val::Pairs(&[("COMPANY", "from policy")]))]);
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("1", "COMPANY", "from preference", "U", "", SYS), var("2", "OTHER", "x", "U", "", SYS)]));
        let r = run(&mut h);
        assert_eq!(pam_vars(&h), vec!["OTHER=\"x\"", "COMPANY=\"from policy\""]);
        assert!(r[1].warnings.iter().any(|w| w.contains("COMPANY") && w.contains("policy")), "{:?}", r[1].warnings);
    }

    #[test]
    fn create_update_replace_delete() {
        let mut h = Harness::new();
        h.put("/etc/environment", "PATH=\"/usr/local/bin:/usr/bin\"\nLANG=C.UTF-8\n");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[
                var("1", "A", "first", "C", "", SYS),
                var("2", "A", "second", "C", "", SYS),         // exists now: left alone
                var("3", "LANG", "de_DE.UTF-8", "C", "", SYS), // set in /etc/environment: left alone
                var("4", "B", "one", "U", "", SYS),
                var("5", "B", "two", "R", "", SYS),
                var("6", "C", "gone", "U", "", SYS),
                var("7", "C", "", "D", "", SYS),
            ]),
        );
        let r = run(&mut h);
        assert!(r[0].items.iter().all(|i| i.outcome == ItemOutcome::Applied), "{:?}", r[0].items);
        assert_eq!(pam_vars(&h), vec!["A=\"first\"", "B=\"two\""]);
    }

    #[test]
    fn partial_path_items_add_and_remove_one_element() {
        let mut h = Harness::new();
        h.put("/etc/environment", "PATH=\"/usr/local/bin:/usr/bin:/bin:/usr/games\"\n");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[
                var("1", "PATH", "/opt/tool/bin", "U", RP, PARTIAL),
                var("2", "PATH", "/usr/games", "D", RP, PARTIAL),
                var("3", "PATH", "/usr/bin", "U", RP, PARTIAL), // there already: nothing to undo later
                var("4", "MANPATH", "/opt/man;/opt/man2", "U", "", PARTIAL),
            ]),
        );
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["MANPATH=\"/opt/man:/opt/man2\"", "PATH=\"/usr/local/bin:/usr/bin:/bin:/opt/tool/bin\""]);
        // Idempotent.
        run(&mut h);
        assert_eq!(pam_vars(&h)[1], "PATH=\"/usr/local/bin:/usr/bin:/bin:/opt/tool/bin\"");

        // The removePolicy items go: exactly their changes are undone.
        h.gpo_dirs.clear();
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("4", "MANPATH", "/opt/man;/opt/man2", "U", "", PARTIAL)]));
        let r = run(&mut h);
        assert_eq!(r[0].items.iter().filter(|i| i.outcome == ItemOutcome::Removed).count(), 3);
        assert_eq!(pam_vars(&h), vec!["MANPATH=\"/opt/man:/opt/man2\""], "PATH is back to its base, which lgp does not write");
    }

    /// Windows' Partial adds an element only when the list does not have it.
    #[test]
    fn partial_system_elements_are_never_doubled() {
        let mut h = Harness::new();
        h.put("/etc/environment", "PATH=\"/usr/local/bin:/usr/bin:/opt/acme/bin\"\n");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[var("1", "PATH", "/opt/acme/bin;/opt/new;/opt/new", "U", RP, PARTIAL), var("2", "PATH", "/opt/new", "U", RP, PARTIAL)]),
        );
        run(&mut h);
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["PATH=\"/usr/local/bin:/usr/bin:/opt/acme/bin:/opt/new\"".to_string()]);
    }

    #[test]
    fn whole_value_items_revert_to_what_was_there() {
        let mut h = Harness::new();
        gpo(&mut h, "Base", "Machine", FILE, &vars_xml(&[var("1", "MODE", "base", "U", "", SYS)]));
        gpo(&mut h, "Over", "Machine", FILE, &vars_xml(&[var("2", "MODE", "override", "U", RP, SYS), var("3", "NEW", "x", "U", RP, SYS)]));
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["MODE=\"override\"", "NEW=\"x\""]);
        h.gpo_dirs.retain(|g| g.applied.name == "Base");
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["MODE=\"base\""]);
    }

    #[test]
    fn variable_references_expand() {
        let mut h = Harness::new();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[
                var("1", "APPHOME", "%ProgramData%/acme", "U", "", SYS),
                var("2", "APPBIN", "%APPHOME%/bin:%PATH%", "U", "", SYS),
                var("3", "ODD", "%NOPE%/x", "U", "", SYS),
                var("4", "WIN", "%SystemDrive%\\x", "U", "", SYS),
            ]),
        );
        let r = run(&mut h);
        assert_eq!(pam_vars(&h), vec![format!("APPBIN=\"/var/lib/acme/bin:{DEFAULT_PATH}\""), "APPHOME=\"/var/lib/acme\"".into(), "ODD=\"%NOPE%/x\"".into()]);
        assert!(r[0].warnings.iter().any(|w| w.contains("%NOPE%")), "{:?}", r[0].warnings);
        assert_eq!(r[0].items[3].outcome, ItemOutcome::Skipped);
        assert!(r[0].items[3].detail.as_deref().unwrap().contains("%SystemDrive%"));
    }

    #[test]
    fn invalid_items_are_skipped_with_a_warning() {
        let mut h = Harness::new();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[
                var("1", "1BAD", "x", "U", "", SYS),
                var("2", "NL", "a&#10;b", "U", "", SYS),
                var("3", "MINE", "x", "U", "", r#"user="1" partial="0""#),
            ]),
        );
        let r = run(&mut h);
        assert!(r[0].items.iter().all(|i| i.outcome == ItemOutcome::Skipped), "{:?}", r[0].items);
        assert_eq!(r[0].warnings.len(), 3, "{:?}", r[0].warnings);
        assert!(r[0].warnings[2].contains("SYSTEM account"));
        assert!(h.file(PAM_ENV_FILE).is_none());
    }

    #[test]
    fn loader_and_shell_variables_are_refused_as_system_variables() {
        let mut h = Harness::new();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &vars_xml(&[
                var("1", "LD_PRELOAD", "/tmp/evil.so", "U", "", SYS),
                var("2", "BASH_ENV", "/tmp/x", "U", "", SYS),
                var("3", "ld_library_path", "/tmp", "U", "", SYS),
                var("4", "PYTHONPATH", "/tmp", "U", "", SYS),
                var("5", "FINE", "ok", "U", "", SYS),
            ]),
        );
        let r = run(&mut h);
        let o: Vec<_> = r[0].items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Skipped, ItemOutcome::Skipped, ItemOutcome::Skipped, ItemOutcome::Skipped, ItemOutcome::Applied]);
        assert!(r[0].items[0].detail.as_deref().unwrap().contains("LD_PRELOAD changes how programs load libraries"), "{:?}", r[0].items);
        assert_eq!(pam_vars(&h), vec!["FINE=\"ok\"".to_string()]);
        // One already in the state (an older lgp) is not written either.
        let mut map: VarMap = h.state.cse_get(VARS_KEY).unwrap();
        map.insert("LD_PRELOAD".into(), Value::Set("/tmp/evil.so".into()));
        h.state.cse_set(VARS_KEY, &map);
        assert_eq!(system_variables(&h.sys, &h.state).unwrap(), vec![("FINE".to_string(), "ok".to_string())]);
    }

    #[test]
    fn leave_removes_tattooed_variables_too() {
        let mut h = Harness::new();
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("1", "KEEP", "x", "U", "", SYS)]));
        run(&mut h);
        assert!(h.file(PROFILE).is_some());
        h.gpo_dirs.clear();
        h.target = crate::cse::Target { leaving: true, ..Default::default() };
        run(&mut h);
        assert!(h.file(PROFILE).is_none() && h.file(PAM_ENV_FILE).is_none());
        assert!(h.state.files.is_empty() && h.state.cse.is_empty(), "{:?}", h.state.cse);
    }

    #[test]
    fn user_variables_go_to_the_users_file_and_hooks() {
        let mut h = Harness::new();
        let u = jdoe();
        gpo(
            &mut h,
            "G",
            "User",
            FILE,
            &vars_xml(&[
                var("1", "EDITOR", "vim", "U", RP, r#"user="1" partial="0""#),
                var("2", "PATH", "%UserProfile%/bin", "U", RP, r#"user="1" partial="1""#),
                var("3", "SYSWIDE", "x", "U", "", SYS),
            ]),
        );
        let [r, _] = run_user(&mut h, &u);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped]);
        let f = h.file("/etc/lgp/user-environment/1500.sh").unwrap();
        assert!(f.contains("\n# lgp-user: jdoe\n"), "{f}");
        let file_mode =
            std::fs::metadata(h.sys.path("/etc/lgp/user-environment/1500.sh")).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        assert_eq!(file_mode.unwrap(), 0o600, "only the user (who owns it on a real system) reads it");
        assert!(f.contains("_lgp_vars='EDITOR PATH'\n"), "{f}");
        assert!(f.contains("export EDITOR='vim'\n"), "{f}");
        assert!(f.contains("case \":${PATH-}:\" in *:'/home/jdoe/bin':*) ;; *) PATH=\"${PATH:+$PATH:}\"'/home/jdoe/bin' ;; esac\nexport PATH\n"), "{f}");
        assert!(h.file(PROFILE_HOOK).unwrap().contains("/etc/lgp/user-environment/$(id -u).sh"));
        let generator = h.file(GENERATOR_HOOK).unwrap();
        assert!(generator.starts_with("#!/bin/sh\n") && generator.contains("for v in $_lgp_vars; do"), "{generator}");
        assert_eq!(std::fs::metadata(h.sys.path(GENERATOR_HOOK)).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777).unwrap(), 0o755);
        assert!(h.state.files.contains_key("/etc/lgp/user-environment/1500.sh"));

        // A file the user made huge is not read: it is replaced.
        let big = "#".repeat(MAX_USER_FILE as usize + 1);
        h.put("/etc/lgp/user-environment/1500.sh", &big);
        run_user(&mut h, &u);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").unwrap().contains("export EDITOR='vim'"));

        // Root (or an unresolved user outside leave) gets no file.
        let root = crate::cse::UserInfo { name: "root".into(), uid: 0, gid: 0, home: "/root".into() };
        assert!(run_user(&mut h, &root).iter().all(|r| r.status == CseStatus::NotApplicable));
        assert!(!h.sys.path("/etc/lgp/user-environment/0.sh").exists());

        // The items go: the file and the hooks too.
        h.gpo_dirs.clear();
        let [r, _] = run_user(&mut h, &u);
        assert_eq!(r.items.len(), 2);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").is_none());
        assert!(h.file(PROFILE_HOOK).is_none() && h.file(GENERATOR_HOOK).is_none());
        assert!(!h.sys.path(USER_DIR).exists());
    }

    /// First logon: pam_systemd started the user's manager before lgp wrote the
    /// file, so lgp has it re-run its environment generators (and unset what went).
    #[test]
    fn the_running_user_manager_is_refreshed() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        install(&h.sys, "setpriv");
        let u = jdoe();
        let reloads =
            |h: &Harness| h.fake.commands().iter().filter(|c| *c == "setpriv --reuid=1500 --regid=1500 --clear-groups systemctl --user daemon-reload").count();
        let items = |editor: bool| {
            let mut v = vec![var("2", "LGP_DOLLAR", "a$HOME b", "U", RP, r#"user="1" partial="0""#)];
            if editor {
                v.push(var("1", "EDITOR", "vim", "U", RP, r#"user="1" partial="0""#));
            }
            vars_xml(&v)
        };
        // No manager running: nothing to tell.
        gpo(&mut h, "G", "User", FILE, &items(true));
        run_user(&mut h, &u);
        assert_eq!(reloads(&h), 0);
        // Running: reloaded once per change, not when nothing changed.
        std::fs::create_dir_all(h.sys.path("/run/user/1500/systemd")).unwrap();
        gpo(&mut h, "G", "User", FILE, &items(true).replace("vim", "nano"));
        run_user(&mut h, &u);
        assert_eq!(reloads(&h), 1);
        run_user(&mut h, &u);
        assert_eq!(reloads(&h), 1);
        // A variable goes: unset in the manager, then reload.
        gpo(&mut h, "G", "User", FILE, &items(false));
        run_user(&mut h, &u);
        let cmds = h.fake.commands();
        let n = cmds.len();
        assert_eq!(
            cmds[n - 2..],
            [
                "setpriv --reuid=1500 --regid=1500 --clear-groups systemctl --user unset-environment EDITOR".to_string(),
                "setpriv --reuid=1500 --regid=1500 --clear-groups systemctl --user daemon-reload".into()
            ]
        );
        // Best effort: a failure is a warning, not an error.
        h.fake.respond("setpriv --reuid=1500", 1, "");
        gpo(&mut h, "G", "User", FILE, &items(true));
        let [_, r] = run_user(&mut h, &u);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.warnings.iter().any(|w| w.contains("next logon")), "{:?}", r.warnings);
    }

    /// The soak lab: `systemctl --user -M <uid>@` reached the manager through a
    /// bridge started with PAM service `login`, a logon that lgp's session hook
    /// took for the user's (it waited 15 s for this refresh's lock, ran the logon
    /// scripts again, and the daemon ran the logoff work after it). The manager
    /// is reached with the user's ids and runtime folder, without PAM.
    #[test]
    fn the_user_manager_is_reached_without_a_pam_logon() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        install(&h.sys, "setpriv");
        std::fs::create_dir_all(h.sys.path("/run/user/1500/systemd")).unwrap();
        let u = UserInfo { gid: 513, ..jdoe() };
        gpo(&mut h, "G", "User", FILE, &vars_xml(&[var("1", "EDITOR", "vim", "U", RP, r#"user="1" partial="0""#)]));
        run_user(&mut h, &u);
        assert!(!h.fake.commands().iter().any(|c| c.contains(" -M ") || c.contains("--machine")), "{:?}", h.fake.commands());
        let cmds = h.fake.cmds_of("setpriv --reuid=1500 --regid=513 --clear-groups systemctl --user daemon-reload");
        assert_eq!(cmds.len(), 1, "{:?}", h.fake.commands());
        let c = &cmds[0];
        assert!(c.clean_env, "the daemon's environment is not passed on");
        let env = |k: &str| c.env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(env("XDG_RUNTIME_DIR"), Some("/run/user/1500"));
        assert_eq!(env("DBUS_SESSION_BUS_ADDRESS"), Some("unix:path=/run/user/1500/bus"));

        // No setpriv: the manager is left alone (nothing that opens a session is tried), with a warning.
        std::fs::remove_file(h.sys.path("/usr/bin/setpriv")).unwrap();
        gpo(&mut h, "G", "User", FILE, &vars_xml(&[var("1", "EDITOR", "nano", "U", RP, r#"user="1" partial="0""#)]));
        let before = h.fake.commands().len();
        let [_, r] = run_user(&mut h, &u);
        assert!(!h.fake.commands()[before..].iter().any(|c| c.contains("systemctl")), "{:?}", h.fake.commands());
        assert!(r.warnings.iter().any(|w| w.contains("setpriv")), "{:?}", r.warnings);
    }

    #[test]
    fn a_reused_uid_does_not_inherit_a_file() {
        let mut h = Harness::new();
        let u = jdoe();
        h.put("/etc/lgp/user-environment/1500.sh", "# lgp-user: olduser\nexport SECRET='x'\n");
        gpo(&mut h, "G", "User", FILE, &vars_xml(&[var("1", "EDITOR", "vim", "U", RP, r#"user="1" partial="0""#)]));
        run_user(&mut h, &u);
        let f = h.file("/etc/lgp/user-environment/1500.sh").unwrap();
        assert!(f.contains("# lgp-user: jdoe") && !f.contains("SECRET"), "{f}");
        // ... and when the items go, it is not restored either.
        h.gpo_dirs.clear();
        run_user(&mut h, &u);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").is_none());
        assert!(h.state.files.is_empty() && h.state.cse.keys().all(|k| !k.starts_with(VARS_KEY)), "{:?}", h.state.cse.keys());
    }

    /// systemd's reading of a generator's output (`load_env_file_pairs`, double
    /// quotes): a backslash before `"`, `\`, `` ` `` or `$` gives that character,
    /// before anything else it stays; no variable is expanded.
    fn systemd_env_pairs(out: &str) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        for line in out.lines() {
            let (k, v) = line.split_once('=').unwrap();
            let inner = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).expect("double-quoted");
            let (mut val, mut chars) = (String::new(), inner.chars());
            while let Some(c) = chars.next() {
                match c {
                    '\\' => match chars.next().unwrap() {
                        e @ ('"' | '\\' | '`' | '$') => val.push(e),
                        e => {
                            val.push('\\');
                            val.push(e);
                        }
                    },
                    '"' => panic!("an unescaped quote ends the value early: {line}"),
                    c => val.push(c),
                }
            }
            pairs.push((k.to_owned(), val));
        }
        pairs
    }

    #[test]
    fn generated_shell_runs() {
        // The user file and both hooks, run by a real sh when there is one.
        if !std::path::Path::new("/bin/sh").exists() || !std::path::Path::new("/usr/bin/sed").exists() && !std::path::Path::new("/bin/sed").exists() {
            return;
        }
        let me = std::process::Command::new("id").arg("-un").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default();
        if me.is_empty() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("u.sh");
        let tricky = "it's \"q\" $x ${HOME} $$ `y` \\z \\$w \\\\";
        let sh = |script: &str| {
            let out = std::process::Command::new("/bin/sh").args(["-c", script]).env("PATH", "/usr/bin:/bin").output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let gen = generator_hook().replace(&format!("{USER_DIR}/$(id -u).sh"), &file.to_string_lossy());
        let prof = |tail: &str| format!("{}{tail}", profile_hook().replace(&format!("{USER_DIR}/$(id -u).sh"), &file.to_string_lossy()));

        std::fs::write(&file, user_script(&me, &[("A".into(), tricky.into()), ("PATH".into(), "/opt/b".into())])).unwrap();
        let out = sh(&gen);
        assert_eq!(out, "A=\"it's \\\"q\\\" \\$x \\${HOME} \\$\\$ \\`y\\` \\\\z \\\\\\$w \\\\\\\\\"\nPATH=\"/usr/bin:/bin:/opt/b\"\n");
        // What systemd makes of it: the values, literally.
        assert_eq!(systemd_env_pairs(&out), vec![("A".to_string(), tricky.to_string()), ("PATH".into(), "/usr/bin:/bin:/opt/b".into())]);
        assert_eq!(sh(&prof("printf '%s|%s|%s' \"$A\" \"$PATH\" \"$_lgp_vars\"")), format!("{tricky}|/usr/bin:/bin:/opt/b|"));

        // Partial PATH elements are added only when missing, like Windows: a
        // .bashrc that adds them too, or the generator run again on a reload.
        std::fs::write(&file, user_script(&me, &[("PATH".into(), "/home/x/bin:/opt/c:/opt/c".into())])).unwrap();
        let with = |path: &str, script: &str| {
            let out = std::process::Command::new("/bin/sh").args(["-c", script]).env("PATH", path).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        let once = with("/usr/bin:/bin:/home/x/bin", &prof("printf '%s' \"$PATH\""));
        assert_eq!(once, "/usr/bin:/bin:/home/x/bin:/opt/c");
        assert_eq!(with(&once, &prof("printf '%s' \"$PATH\"")), once, "sourced twice: unchanged");
        let gen_out = with("/usr/bin:/bin", &gen);
        assert_eq!(gen_out, "PATH=\"/usr/bin:/bin:/home/x/bin:/opt/c\"\n");
        assert_eq!(with("/usr/bin:/bin:/home/x/bin:/opt/c", &gen), gen_out, "a reload does not append again");

        // A file naming someone else (a uid used again) is ignored by both hooks.
        std::fs::write(&file, user_script("someone-else", &[("A".into(), "x".into())])).unwrap();
        assert_eq!(sh(&gen), "");
        assert_eq!(sh(&prof("printf '%s' \"${A-unset}\"")), "unset");
    }
}
