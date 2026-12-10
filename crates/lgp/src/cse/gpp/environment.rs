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
//! (the `lgp pam` session hook) to `/etc/lgp/user-environment/<uid>.sh`, read
//! by login shells through `/etc/profile.d/lgp-user-environment.sh` and by the
//! user's systemd manager (graphical sessions, user services) through a user
//! environment generator. They override system variables; a user `PATH` is
//! appended to the system one, as on Windows. Non-login PAM sessions (`ssh host
//! command`) do not see them.
//!
//! A user variable in Computer Configuration (the SYSTEM account's on Windows)
//! and a system variable in User Configuration are skipped with a warning.
//! Items without "Remove this item when it is no longer applied" stay set
//! (tattooed) until a Delete item removes them; `lgp leave` removes every
//! variable lgp set, since they live only in lgp's own files.

use super::vars::Vars;
use super::{process, Handler, PrefItem};
use crate::cse::environment::valid_var;
use crate::cse::{header, Cse, CseCtx, Outcome};
use crate::state::{DesiredFile, State};
use crate::sys::{sh_quote, Sys};
use anyhow::Result;
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
pub fn system_variables(sys: &Sys, state: &State) -> Vec<(String, String)> {
    let map: VarMap = state.cse_get(VARS_KEY);
    map.iter().filter_map(|(k, v)| effective(v, &base_elements(sys, Scope::Machine, k)).map(|v| (k.clone(), v))).collect()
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
    vars: Vars,
    key: String,
}

impl Env {
    fn new(ctx: &CseCtx, scope: Scope) -> Self {
        Env { scope, vars: Vars::new(ctx, scope), key: vars_key(ctx.user.filter(|_| scope == Scope::User).map(|u| u.name.as_str())) }
    }

    /// `%NAME%` of an environment variable: what preferences set (the user's,
    /// then the computer's), then `/etc/environment`.
    fn lookup(&self, ctx: &CseCtx, name: &str) -> Option<String> {
        let mut maps: Vec<VarMap> = vec![ctx.state.cse_get(&self.key)];
        if self.scope == Scope::User {
            maps.push(ctx.state.cse_get(VARS_KEY));
        }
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
        let expanded = match self.vars.expand(item.prop("value"), &|n| self.lookup(ctx, n)) {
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
        let mut map: VarMap = ctx.state.cse_get(&self.key);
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
        let mut map: VarMap = ctx.state.cse_get(&self.key);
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
        let mut h = Env::new(ctx, Scope::User);
        let outcome = process(ctx, Scope::User, FILE, &mut h);
        if ctx.target.leaving {
            ctx.state.cse.remove(&h.key);
        }
        // An empty user variable is no variable: the map holds exactly what the file sets
        // (so the file is what `lgp leave` finds the user by).
        let mut map: VarMap = ctx.state.cse_get(&h.key);
        map.retain(|_, v| effective(v, &[]).is_some());
        save(ctx, &h.key, &map);
        let vars: Vec<(String, String)> = map.iter().filter_map(|(k, v)| effective(v, &[]).map(|v| (k.clone(), v))).collect();
        let desired = if vars.is_empty() { Vec::new() } else { vec![DesiredFile::new(user_file(user.uid), user_script(&user.name, &vars), 0o644)] };
        let written = ctx.sync_files(&desired);
        hooks(ctx)?;
        written?;
        outcome
    }
}

pub fn user_file(uid: u32) -> String {
    format!("{USER_DIR}/{uid}.sh")
}

/// The user's variables as sh: sourced by the profile hook and the generator.
/// `_lgp_vars` lists them for the generator.
fn user_script(user: &str, vars: &[(String, String)]) -> String {
    let mut s = header("#", &format!("environment variables of user {user} (User Configuration > Preferences)"));
    let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
    s.push_str(&format!("_lgp_vars={}\n", sh_quote(&names.join(" "))));
    for (k, v) in vars {
        if k == "PATH" {
            // Appended to the system PATH, as Windows does with a user Path.
            s.push_str(&format!("export PATH=\"${{PATH:+$PATH:}}\"{}\n", sh_quote(v)));
        } else {
            s.push_str(&format!("export {k}={}\n", sh_quote(v)));
        }
    }
    s
}

fn profile_hook() -> String {
    format!(
        "{}_lgp_env=\"{USER_DIR}/$(id -u).sh\"\nif [ -r \"$_lgp_env\" ]; then . \"$_lgp_env\"; fi\nunset _lgp_env _lgp_vars\n",
        header("#", "user environment variables from User Configuration > Preferences")
    )
}

fn generator_hook() -> String {
    format!(
        "#!/bin/sh\n{}f=\"{USER_DIR}/$(id -u).sh\"\n[ -r \"$f\" ] || exit 0\n. \"$f\"\nfor v in $_lgp_vars; do\n  eval \"x=\\${{$v}}\"\n  printf '%s=\"%s\"\\n' \"$v\" \"$(printf '%s' \"$x\" | sed 's/[\\\\\"`$]/\\\\&/g')\"\ndone\nexit 0\n",
        header("#", "user environment variables from User Configuration > Preferences, for the user's systemd manager")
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
        let st: Records<EnvRecord> = h.state.cse_get("gpp-environment");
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
                var("4", "PYTHONPATH", "/opt/py;/opt/py2", "U", "", PARTIAL),
            ]),
        );
        run(&mut h);
        assert_eq!(pam_vars(&h), vec!["PATH=\"/usr/local/bin:/usr/bin:/bin:/opt/tool/bin\"", "PYTHONPATH=\"/opt/py:/opt/py2\""]);
        // Idempotent.
        run(&mut h);
        assert_eq!(pam_vars(&h)[0], "PATH=\"/usr/local/bin:/usr/bin:/bin:/opt/tool/bin\"");

        // The removePolicy items go: exactly their changes are undone.
        h.gpo_dirs.clear();
        gpo(&mut h, "G", "Machine", FILE, &vars_xml(&[var("4", "PYTHONPATH", "/opt/py;/opt/py2", "U", "", PARTIAL)]));
        let r = run(&mut h);
        assert_eq!(r[0].items.iter().filter(|i| i.outcome == ItemOutcome::Removed).count(), 3);
        assert_eq!(pam_vars(&h), vec!["PYTHONPATH=\"/opt/py:/opt/py2\""], "PATH is back to its base, which lgp does not write");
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
        let r = h.run_with(&EnvironmentPrefsUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped]);
        let f = h.file("/etc/lgp/user-environment/1500.sh").unwrap();
        assert!(f.contains("_lgp_vars='EDITOR PATH'\n"), "{f}");
        assert!(f.contains("export EDITOR='vim'\n"), "{f}");
        assert!(f.contains("export PATH=\"${PATH:+$PATH:}\"'/home/jdoe/bin'\n"), "{f}");
        assert!(h.file(PROFILE_HOOK).unwrap().contains("/etc/lgp/user-environment/$(id -u).sh"));
        let generator = h.file(GENERATOR_HOOK).unwrap();
        assert!(generator.starts_with("#!/bin/sh\n") && generator.contains("for v in $_lgp_vars; do"), "{generator}");
        assert_eq!(std::fs::metadata(h.sys.path(GENERATOR_HOOK)).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777).unwrap(), 0o755);
        assert!(h.state.files.contains_key("/etc/lgp/user-environment/1500.sh"));

        // The items go: the file and the hooks too.
        h.gpo_dirs.clear();
        let r = h.run_with(&EnvironmentPrefsUser, None, Some(&u));
        assert_eq!(r.items.len(), 2);
        assert!(h.file("/etc/lgp/user-environment/1500.sh").is_none());
        assert!(h.file(PROFILE_HOOK).is_none() && h.file(GENERATOR_HOOK).is_none());
        assert!(!h.sys.path(USER_DIR).exists());
    }

    #[test]
    fn generated_shell_runs() {
        // The user file and both hooks, run by a real sh when there is one.
        if !std::path::Path::new("/bin/sh").exists() || !std::path::Path::new("/usr/bin/sed").exists() && !std::path::Path::new("/bin/sed").exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("u.sh");
        std::fs::write(&file, user_script("jdoe", &[("A".into(), "it's \"q\" $x `y` \\z".into()), ("PATH".into(), "/opt/b".into())])).unwrap();
        let gen = generator_hook().replace(&format!("{USER_DIR}/$(id -u).sh"), &file.to_string_lossy());
        let out = std::process::Command::new("/bin/sh").args(["-c", &gen]).env("PATH", "/usr/bin:/bin").output().unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out, "A=\"it's \\\"q\\\" \\$x \\`y\\` \\\\z\"\nPATH=\"/usr/bin:/bin:/opt/b\"\n");
        let prof = profile_hook().replace(&format!("{USER_DIR}/$(id -u).sh"), &file.to_string_lossy());
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{prof}printf '%s|%s|%s' \"$A\" \"$PATH\" \"$_lgp_vars\"")])
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "it's \"q\" $x `y` \\z|/usr/bin:/bin:/opt/b|");
    }
}
