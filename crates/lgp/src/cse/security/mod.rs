//! Security Settings (Computer Configuration > Policies > Windows Settings >
//! Security Settings): the security template GPMC writes to each GPO's
//! `Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`.
//!
//! Every applied GPO's template is read in GPO order and merged per setting, the
//! highest-precedence GPO winning ([`lgp_core::inf::merge`]), as on Windows. Applied so
//! far: Account Policies (password and lockout policy) for **local** accounts
//! ([`account`]); domain accounts follow the domain's policy on the domain
//! controllers. The minimum length and complexity go to pwquality through the
//! "Local Account Security" extension ([`crate::cse::pwquality`]), which writes that file.
//! Restricted Groups ([`restricted_groups`]) set the members of local groups.
//!
//! Unlike Windows, which leaves most security settings in place when a GPO stops
//! applying ("tattooing"), lgp reverts them: login.defs keys, each account's
//! password ages, PAM features and files, group members go back to what they were.
//!
//! When lgp cannot tell what applies (a template that cannot be read, or offline a
//! GPO that set security settings and is not in the cache) nothing is changed.

pub mod account;
pub mod restricted_groups;

use super::gpp::{ItemOutcome, ItemResult};
use super::{Cse, CseCtx, Outcome};
use crate::ad::sysvol::find_case_insensitive;
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use lgp_core::inf::{merge, Inf};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ID: &str = "security";
/// Where GPMC writes the security template, relative to the GPO folder.
pub const INF_PATH: &str = "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf";

/// What the extension changed, to revert it (`State::cse["security"]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecState {
    /// GUIDs of the GPOs whose template was read at the last refresh.
    pub gpos: Vec<String>,
    /// The login.defs keys lgp set, per file (`/etc/login.defs` or lgp's drop-in), with
    /// the line each had in that file before (None: there was none).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub defs: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// The same keys without their file, as state.json may still hold them: moved to
    /// `defs` before use ([`account::migrate_login_defs`]), so a revert reaches them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub login_defs: BTreeMap<String, Option<String>>,
    /// Local accounts whose password ages lgp changed, with the values before.
    pub aging: BTreeMap<String, account::Aging>,
    /// authselect features lgp enabled on its profile (RedHat family).
    pub authselect_features: Vec<String>,
    /// Restricted Groups: the members lgp added and removed, per group.
    #[serde(skip_serializing_if = "restricted_groups::RgState::is_empty")]
    pub restricted: restricted_groups::RgState,
}

/// A GPO's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpoRef {
    pub guid: String,
    pub name: String,
}

/// The applied GPOs' templates, in GPO order.
#[derive(Debug, Default)]
pub struct Templates {
    pub docs: Vec<(GpoRef, Inf)>,
    /// Why nothing may change at this refresh.
    pub hold: Option<String>,
}

/// One setting after the merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The key as the winning GPO wrote it.
    pub key: String,
    /// The value, unquoted.
    pub text: String,
    pub number: Option<i64>,
    /// The winning GPO's name.
    pub gpo: String,
}

impl Templates {
    /// The merged `[System Access]` section (Account Policies and some Security Options).
    pub fn system_access(&self) -> Vec<Setting> {
        merge(&self.docs, "System Access")
            .into_iter()
            .map(|m| Setting { key: m.line.key.clone().unwrap_or_default(), text: m.line.text(), number: m.line.number(), gpo: m.source.name.clone() })
            .collect()
    }
}

/// Reads every applied GPO's security template.
pub fn load(ctx: &CseCtx) -> Result<Templates> {
    let mut t = Templates::default();
    for gd in ctx.gpo_dirs {
        let Some(path) = find_case_insensitive(&gd.dir, INF_PATH) else { continue };
        match std::fs::read(&path) {
            Ok(bytes) => t.docs.push((GpoRef { guid: gd.applied.guid.to_ascii_uppercase(), name: gd.applied.name.clone() }, Inf::from_bytes(&bytes))),
            Err(e) => {
                t.hold.get_or_insert(format!("GPO {}: cannot read {}: {e}; security settings are left as they are", gd.applied.name, path.display()));
            }
        }
    }
    if ctx.target.offline {
        let st: SecState = ctx.state.cse_get(ID)?;
        let read: Vec<String> = ctx.gpo_dirs.iter().map(|g| g.applied.guid.to_ascii_uppercase()).collect();
        if let Some(missing) = st.gpos.iter().find(|g| !read.contains(g)) {
            t.hold.get_or_insert(format!(
                "offline, and GPO {missing} (security settings at the last refresh) is not in the cache: security settings are left as they are"
            ));
        }
    }
    Ok(t)
}

/// `[System Access]` keys: (key, GPMC folder, GPMC name, applied by lgp).
const SYSTEM_ACCESS: &[(&str, &str, &str, bool)] = &[
    ("PasswordHistorySize", "Password Policy", "Enforce password history", true),
    ("MaximumPasswordAge", "Password Policy", "Maximum password age", true),
    ("MinimumPasswordAge", "Password Policy", "Minimum password age", true),
    ("MinimumPasswordLength", "Password Policy", "Minimum password length", true),
    ("PasswordComplexity", "Password Policy", "Password must meet complexity requirements", true),
    ("ClearTextPassword", "Password Policy", "Store passwords using reversible encryption", false),
    ("LockoutDuration", "Account Lockout Policy", "Account lockout duration", true),
    ("LockoutBadCount", "Account Lockout Policy", "Account lockout threshold", true),
    ("ResetLockoutCount", "Account Lockout Policy", "Reset account lockout counter after", true),
    ("AllowAdministratorLockout", "Account Lockout Policy", "Allow Administrator account lockout", true),
    ("EnableAdminAccount", "Security Options", "Accounts: Administrator account status", false),
    ("EnableGuestAccount", "Security Options", "Accounts: Guest account status", false),
    ("NewAdministratorName", "Security Options", "Accounts: Rename administrator account", false),
    ("NewGuestName", "Security Options", "Accounts: Rename guest account", false),
    ("LSAAnonymousNameLookup", "Security Options", "Network access: Allow anonymous SID/Name translation", false),
    ("ForceLogoffWhenHourExpire", "Security Options", "Network security: Force logoff when logon hours expire", false),
    ("RequireLogonToChangePassword", "Security Options", "Require logon to change password", false),
];

/// What `lgp result` says about each applied setting, by lower-case key.
pub type Notes = BTreeMap<String, (ItemOutcome, String)>;

pub struct SecuritySettings;

impl Cse for SecuritySettings {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "Security Settings"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let t = load(ctx)?;
        if let Some(why) = &t.hold {
            ctx.warnings.push(why.clone());
            return Ok(Outcome::Applied);
        }
        let mut st: SecState = ctx.state.cse_get(ID)?;
        let settings = t.system_access();
        let policy = account::Policy::from_settings(&settings);
        let mut notes = Notes::new();
        let mut errors = account::apply(ctx, &policy, &mut st, &mut notes);
        let mut groups = Vec::new();
        errors.extend(restricted_groups::apply(ctx, &t, &mut st, &mut groups));
        st.gpos = t.docs.iter().map(|(g, _)| g.guid.clone()).collect();
        if st == SecState::default() {
            ctx.state.cse.remove(ID);
        } else {
            ctx.state.cse_set(ID, &st);
        }
        report(ctx, &t, &settings, &notes);
        ctx.items.extend(groups);
        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }
        if t.docs.is_empty() && ctx.changes.is_empty() {
            return Ok(Outcome::NotApplicable("no security settings".into()));
        }
        Ok(Outcome::Applied)
    }
}

/// One `lgp result` line per setting: applied (what it became), or skipped with why.
fn report(ctx: &mut CseCtx, t: &Templates, settings: &[Setting], notes: &Notes) {
    for s in settings {
        let known = SYSTEM_ACCESS.iter().find(|k| k.0.eq_ignore_ascii_case(&s.key));
        let (kind, name) = known.map(|k| (k.1.to_owned(), k.2.to_owned())).unwrap_or_else(|| ("System Access".into(), s.key.clone()));
        let (outcome, detail) = match (known, notes.get(&s.key.to_ascii_lowercase())) {
            (_, Some((o, d))) => (*o, d.clone()),
            (Some(k), None) if !k.3 => (ItemOutcome::Skipped, format!("{}: not applicable on Linux", s.text)),
            (Some(_), None) => (ItemOutcome::Applied, s.text.clone()),
            (None, None) => (ItemOutcome::Skipped, format!("{}: not supported by lgp", s.text)),
        };
        ctx.items.push(ItemResult { gpo: s.gpo.clone(), kind, name, outcome, detail: Some(detail) });
    }
    for (gpo, inf) in &t.docs {
        for sec in &inf.sections {
            let why = match sec.name.to_ascii_lowercase().as_str() {
                "unicode" | "version" | "system access" | "group membership" => continue,
                "privilege rights" => {
                    "logon rights (Allow/Deny log on locally, through Remote Desktop Services) are enforced by SSSD; the others are not applied"
                }
                _ => "not applied by lgp yet",
            };
            ctx.items.push(ItemResult {
                gpo: gpo.name.clone(),
                kind: "Security Settings".into(),
                name: format!("[{}]", sec.name),
                outcome: ItemOutcome::Skipped,
                detail: Some(why.into()),
            });
        }
    }
}

#[cfg(test)]
mod tests;
