//! Resultant Set of Policy: what the last refresh did, saved as JSON and
//! shown by `lgp result` (the `gpresult` of lgp).

use crate::config::STATE_DIR;
use crate::cse::{CseResult, CseStatus};
use crate::source::Principal;
use crate::sys::Sys;
use anyhow::{Context, Result};
use lgp_core::defs::{PolicyState, PolicySummary};
use lgp_core::gpo::Scope;
use lgp_core::resolve::{AppliedGpo, DeniedGpo};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// Native Windows settings lgp honors (Administrative Templates > System > Group
/// Policy), and lgp's own refresh setting for users.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSettings {
    /// "Set Group Policy refresh interval for computers": minutes. In a user's
    /// RSOP, "Set Group Policy refresh interval for users" (User Configuration).
    pub refresh_minutes: Option<u32>,
    /// ...and its random offset, minutes.
    pub refresh_offset_minutes: Option<u32>,
    /// "Turn off background refresh of Group Policy".
    pub background_refresh_disabled: bool,
    /// "Configure user Group Policy loopback processing mode": 1 = Merge, 2 = Replace.
    pub loopback_mode: Option<u32>,
    /// Linux > Group Policy > "User Group Policy refresh interval" (computer):
    /// minutes and random offset when Enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_refresh_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_refresh_offset_minutes: Option<u32>,
    /// ...Disabled: user policy is applied at logon only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_refresh_disabled: bool,
    /// Linux > Group Policy > "Refresh when Group Policy changes" (computer):
    /// the poll interval in minutes when Enabled...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_watch_minutes: Option<u32>,
    /// ...Disabled: no polling.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub change_watch_disabled: bool,
}

/// The change watch's poll interval when the policy is not configured.
pub const CHANGE_WATCH_DEFAULT_MINUTES: u32 = 5;

impl NativeSettings {
    /// How often the change watch polls the directory, in minutes; `None` when
    /// it is off (the Linux policy disabled, or background refresh turned off).
    pub fn change_watch(&self) -> Option<u32> {
        if self.background_refresh_disabled || self.change_watch_disabled {
            return None;
        }
        Some(self.change_watch_minutes.unwrap_or(CHANGE_WATCH_DEFAULT_MINUTES).clamp(1, 1440))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rsop {
    pub scope: Scope,
    pub principal: String,
    pub principal_dn: Option<String>,
    /// The principal's SID and token SIDs, so that an offline refresh can still
    /// evaluate item-level targeting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sids: Vec<String>,
    pub time: String,
    pub online: bool,
    pub dc: Option<String>,
    pub site: Option<String>,
    pub applied: Vec<AppliedGpo>,
    pub denied: Vec<DeniedGpo>,
    pub extensions: Vec<CseResult>,
    pub settings: Vec<PolicySummary>,
    #[serde(default)]
    pub native: NativeSettings,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// What the change watch compares the directory with: the fingerprint of
    /// the SOM chain and GPOs this refresh read (the last one read online, when
    /// it was offline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_fingerprint: Option<String>,
    /// ...read with the user's own ticket (a logon), not the computer's, which
    /// the watch polls with: the two may see different GPOs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub watch_user_ticket: bool,
}

pub fn key_for(principal: &Principal) -> String {
    match principal {
        Principal::Machine => "machine".into(),
        Principal::User { name, .. } => {
            let n = Principal::sam_account_name(name).to_ascii_lowercase();
            format!("user-{}", n.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect::<String>())
        }
    }
}

fn path(key: &str) -> String {
    format!("{STATE_DIR}/rsop/{key}.json")
}

pub fn load(sys: &Sys, key: &str) -> Result<Option<Rsop>> {
    match sys.read_opt(path(key))? {
        None => Ok(None),
        Some(b) => Ok(Some(serde_json::from_slice(&b).with_context(|| format!("corrupt {}", path(key)))?)),
    }
}

/// Every stored RSOP (the machine's and each user's). Fails if one cannot be read,
/// so a caller deciding what is still in use never works from a partial list.
pub fn load_all(sys: &Sys) -> Result<Vec<Rsop>> {
    let dir = sys.path(format!("{STATE_DIR}/rsop"));
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("cannot list {}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(key) = name.strip_suffix(".json") {
            out.extend(load(sys, key)?);
        }
    }
    Ok(out)
}

pub fn save(sys: &Sys, key: &str, rsop: &Rsop) -> Result<()> {
    sys.write_file(path(key), &serde_json::to_vec_pretty(rsop)?, 0o644)
}

pub fn render(r: &Rsop, verbose: bool) -> String {
    let mut o = String::new();
    let who = match r.scope {
        Scope::Machine => "COMPUTER",
        Scope::User => "USER",
    };
    let _ = writeln!(o, "Linux Group Policy results for {who} {}", r.principal);
    if r.dry_run {
        let _ = writeln!(o, "(dry run: nothing was changed)");
    }
    if let Some(dn) = &r.principal_dn {
        let _ = writeln!(o, "  Distinguished name:  {dn}");
    }
    let from = match (&r.dc, r.online) {
        (Some(dc), true) => format!("from {dc}"),
        (_, false) if r.applied.iter().any(|a| a.guid != "Local") => "OFFLINE: using cached GPOs".into(),
        _ => "OFFLINE: local policy only".into(),
    };
    let _ = writeln!(o, "  Last refresh:        {}  ({from})", r.time);
    if let Some(site) = &r.site {
        let _ = writeln!(o, "  Site:                {site}");
    }
    if let Some(m) = r.native.loopback_mode {
        let _ = writeln!(o, "  Loopback processing: {}", if m == 2 { "Replace" } else { "Merge" });
    }
    if r.native.user_refresh_disabled {
        let _ = writeln!(o, "  User policy refresh: at logon only");
    } else if let Some(m) = r.native.user_refresh_minutes {
        let _ = writeln!(o, "  User policy refresh: at logon, then every {m} minutes (plus up to {})", r.native.user_refresh_offset_minutes.unwrap_or(0));
    }
    if r.scope == Scope::Machine {
        let watch = match r.native.change_watch() {
            Some(1) => "every minute".to_owned(),
            Some(m) => format!("every {m} minutes"),
            None => "off".to_owned(),
        };
        let _ = writeln!(o, "  Change watch:        {watch}");
    }

    let _ = writeln!(o, "\nApplied Group Policy Objects (in order of application; later ones win)");
    if r.applied.is_empty() {
        let _ = writeln!(o, "  (none)");
    }
    let width = r.applied.iter().map(|a| a.name.len()).max().unwrap_or(0).max(20);
    for a in &r.applied {
        let enforced = if a.enforced { "  [Enforced]" } else { "" };
        let _ = writeln!(o, "  {:width$}  {}{enforced}", a.name, a.som);
    }
    if !r.denied.is_empty() {
        let _ = writeln!(o, "\nGroup Policy Objects that were not applied");
        let dw = r.denied.iter().map(|d| d.name.len()).max().unwrap_or(0).max(20);
        for d in &r.denied {
            let _ = writeln!(o, "  {:dw$}  {}", d.name, d.reason);
        }
    }

    let _ = writeln!(o, "\nClient-side extensions");
    for x in &r.extensions {
        let status = match x.status {
            CseStatus::Ok if !x.warnings.is_empty() => "WARN",
            CseStatus::Ok => "OK",
            CseStatus::NotApplicable => "N/A",
            CseStatus::Error => "ERROR",
        };
        let summary = match (&x.detail, x.changes.len()) {
            (Some(d), _) => d.lines().next().unwrap_or_default().to_owned(),
            (None, 0) => String::new(),
            (None, 1) => x.changes[0].clone(),
            (None, n) => format!("{n} changes"),
        };
        let _ = writeln!(o, "  {status:5}  {:28}  {summary}", x.name);
        if verbose || x.status == CseStatus::Error {
            for c in x.changes.iter().skip(if x.changes.len() == 1 && x.detail.is_none() { 1 } else { 0 }) {
                let _ = writeln!(o, "         - {c}");
            }
        }
        for i in &x.items {
            let detail = i.detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default();
            let _ = writeln!(o, "         * {:8} {} \"{}\" [GPO {}]{detail}", i.outcome.label(), i.kind, i.name, i.gpo);
        }
        for w in &x.warnings {
            let _ = writeln!(o, "         ! {w}");
        }
    }

    if verbose {
        let _ = writeln!(o, "\nPolicy settings");
        if r.settings.is_empty() {
            let _ = writeln!(o, "  (no Linux policies configured)");
        }
        for s in &r.settings {
            let state = match s.state {
                PolicyState::Enabled => "Enabled",
                PolicyState::Disabled => "Disabled",
                PolicyState::NotConfigured => "Not Configured",
            };
            let _ = writeln!(o, "  {} > {}: {state}    [Winning GPO: {}]", s.category, s.name, s.winning_gpo);
            for (label, value) in &s.values {
                let _ = writeln!(o, "      {label}: {value}");
            }
        }
    }
    if !r.errors.is_empty() {
        let _ = writeln!(o, "\nErrors");
        for e in &r.errors {
            let _ = writeln!(o, "  {}", e.replace('\n', "\n  "));
        }
    }
    o
}
