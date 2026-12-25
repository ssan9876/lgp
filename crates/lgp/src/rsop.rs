//! Resultant Set of Policy: what the last refresh did, saved as JSON and
//! shown by `lgp result` (the `gpresult` of lgp).

use crate::cse::{CseResult, CseStatus};
use crate::link::LinkInfo;
use crate::source::Principal;
use crate::state_paths::{self, rsop_file};
use crate::sys::Sys;
use anyhow::{anyhow, bail, Context, Result};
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
    /// "Configure Group Policy slow link detection" (computer): "Always treat
    /// WWAN connections as a slow link". User refreshes read it from here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slow_link_wwan: bool,
    /// The Windows extensions (lowercase GUIDs) whose "Allow processing across
    /// a slow network connection" is checked (computer; user refreshes too).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slow_link_allowed: Vec<String>,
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

/// The `schema_version` of `lgp result --json` (and of the saved results):
/// docs/schema/rsop.schema.json describes this version. It changes only with a
/// breaking change to the JSON; a field added in a minor release keeps it.
pub const SCHEMA_VERSION: u32 = 1;

/// The `schema_version` field: always [`SCHEMA_VERSION`] when written. Read,
/// an older version (or none: 0.1.0-alpha.8) is printed as this one, because
/// a loaded result takes the shape this binary writes; a newer one is refused,
/// as its fields might mean what this binary cannot tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchemaVersion;

impl Serialize for SchemaVersion {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_u32(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for SchemaVersion {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        match u64::deserialize(d)? {
            v if v > u64::from(SCHEMA_VERSION) => Err(serde::de::Error::custom(newer(v))),
            _ => Ok(SchemaVersion),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rsop {
    /// First, so that a reader sees it before the rest.
    #[serde(default)]
    pub schema_version: SchemaVersion,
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
    /// The link to the DC; `None` offline, where nothing is skipped.
    #[serde(default)]
    pub link: Option<LinkInfo>,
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
    /// When [`Rsop::watch_fingerprint`] was read online, kept through offline
    /// refreshes: the watch's logon baseline follows it, not [`Rsop::time`], so
    /// an offline refresh is not taken for a new logon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_read_at: Option<String>,
}

impl Rsop {
    /// [`Rsop::watch_read_at`], or this RSOP's own time when an earlier version
    /// saved it without one.
    pub fn watch_read(&self) -> &str {
        self.watch_read_at.as_deref().unwrap_or(&self.time)
    }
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

fn newer(version: u64) -> String {
    format!("it was written by a newer lgp (schema_version {version}; this lgp reads up to {SCHEMA_VERSION}): upgrade lgp, or refresh to replace it")
}

/// A saved result of a `schema_version` newer than this lgp reads (a downgrade):
/// typed, so that a refresh can tell it from a missing or damaged one, which it
/// treats as absent (a cache), and stop instead (see `Engine::refresh`).
#[derive(Debug, Clone)]
pub struct NewerResult {
    pub path: String,
    pub found: u64,
}

impl std::fmt::Display for NewerResult {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, newer(self.found))
    }
}

impl std::error::Error for NewerResult {}

/// The result saved under `key`: `None` when there is none; an error when it
/// is damaged, holds a result of the other scope or `key` is no file name ([`rsop_file`]), or a [`NewerResult`]
/// (the error itself, not wrapped).
pub fn load(sys: &Sys, key: &str) -> Result<Option<Rsop>> {
    #[derive(Deserialize)]
    struct Version {
        schema_version: Option<u64>,
    }
    let file = rsop_file(key)?;
    let Some(b) = sys.read_opt(&file)? else { return Ok(None) };
    // Checked first, so that a newer result is not reported as corrupt.
    if let Ok(Version { schema_version: Some(v) }) = serde_json::from_slice(&b) {
        if v > u64::from(SCHEMA_VERSION) {
            return Err(NewerResult { path: file, found: v }.into());
        }
    }
    let r: Rsop = serde_json::from_slice(&b).with_context(|| format!("corrupt {file}"))?;
    // Another principal's result in its place (a copied file) would be shown, and applied again offline, as this one's.
    if r.scope != scope_of(key) {
        bail!("corrupt {file}: it holds the result of a {}, not of a {}", scope_label(r.scope).to_lowercase(), scope_label(scope_of(key)).to_lowercase());
    }
    Ok(Some(r))
}

/// The scope of the result [`key_for`] names `key`.
fn scope_of(key: &str) -> Scope {
    if key == "machine" {
        Scope::Machine
    } else {
        Scope::User
    }
}

/// The one result `lgp result` cannot do without: `user`'s with `--user`, the
/// computer's otherwise. Text, `--json` and `--html` all load it here, so all
/// three give the same message and exit code when it is missing; the HTML
/// report's other sections (the computer's beside a user's) are optional.
pub fn load_required(sys: &Sys, user: Option<&str>) -> Result<Rsop> {
    let principal = match user {
        None => Principal::Machine,
        Some(u) => Principal::User { name: u.to_owned(), ccache: None },
    };
    load(sys, &key_for(&principal))?.ok_or_else(|| anyhow!(nothing_saved(&principal)))
}

fn nothing_saved(principal: &Principal) -> String {
    match principal {
        Principal::Machine => NOTHING_APPLIED.to_owned(),
        Principal::User { name, .. } => format!("no policy result is saved for user {name}: run `sudo lgp update --user {name}`, or log in as {name}"),
    }
}

/// Every stored RSOP (the machine's and each user's). Fails if one cannot be read,
/// so a caller deciding what is still in use never works from a partial list.
pub fn load_all(sys: &Sys) -> Result<Vec<Rsop>> {
    let mut out = Vec::new();
    for key in keys(sys)? {
        out.extend(load(sys, &key)?);
    }
    Ok(out)
}

/// The keys of every stored RSOP ("machine", "user-jdoe", ...), unsorted.
pub fn keys(sys: &Sys) -> Result<Vec<String>> {
    state_paths::rsop_keys(sys)
}

pub fn save(sys: &Sys, key: &str, rsop: &Rsop) -> Result<()> {
    sys.write_file(rsop_file(key)?, &serde_json::to_vec_pretty(rsop)?, 0o644)
}

pub fn render(r: &Rsop, verbose: bool) -> String {
    let mut o = String::new();
    let who = scope_label(r.scope);
    let _ = writeln!(o, "Linux Group Policy results for {who} {}", r.principal);
    if r.dry_run {
        let _ = writeln!(o, "(dry run: nothing was changed)");
    }
    if let Some(dn) = &r.principal_dn {
        let _ = writeln!(o, "  Distinguished name:  {dn}");
    }
    let _ = writeln!(o, "  Last refresh:        {}  ({})", r.time, refresh_source(r));
    if let Some(site) = &r.site {
        let _ = writeln!(o, "  Site:                {site}");
    }
    if let Some(link) = link_label(r) {
        let _ = writeln!(o, "  Link to DC:          {link}");
    }
    if let Some(m) = r.native.loopback_mode {
        let _ = writeln!(o, "  Loopback processing: {}", loopback_label(m));
    }
    if let Some(when) = user_refresh_label(&r.native) {
        let _ = writeln!(o, "  User policy refresh: {when}");
    }
    if let Some(watch) = change_watch_label(r) {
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
        let _ = writeln!(o, "  {:5}  {:28}  {}", status_label(x), x.name, cse_summary(x));
        if verbose || x.status == CseStatus::Error {
            for c in x.changes.iter().skip(if x.changes.len() == 1 && x.detail.is_none() { 1 } else { 0 }) {
                let _ = writeln!(o, "         - {c}");
            }
        }
        for i in &x.items {
            let detail = i.detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default();
            let gpo = if i.gpo.is_empty() { String::new() } else { format!(" [GPO {}]", i.gpo) };
            let _ = writeln!(o, "         * {:8} {} \"{}\"{gpo}{detail}", i.outcome.label(), i.kind, i.name);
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
            let _ = writeln!(o, "  {} > {}: {}    [{WINNING_GPO}: {}]", s.category, s.name, state_label(s.state), s.winning_gpo);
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

// Labels shared by the text report above and the HTML report (rsop_html.rs), so
// the two cannot drift apart.

/// What `lgp result` says when no computer refresh has saved a result yet.
pub const NOTHING_APPLIED: &str = "No policy has been applied yet. Run `sudo lgp update`.";
pub const WINNING_GPO: &str = "Winning GPO";

pub fn scope_label(scope: Scope) -> &'static str {
    match scope {
        Scope::Machine => "COMPUTER",
        Scope::User => "USER",
    }
}

/// Where the refresh got its GPOs: the DC, or why it ran offline.
pub fn refresh_source(r: &Rsop) -> String {
    match (&r.dc, r.online) {
        (Some(dc), true) => format!("from {dc}"),
        (_, false) if r.applied.iter().any(|a| a.guid != "Local") => "OFFLINE: using cached GPOs".into(),
        _ => "OFFLINE: local policy only".into(),
    }
}

pub fn loopback_label(mode: u32) -> &'static str {
    if mode == 2 {
        "Replace"
    } else {
        "Merge"
    }
}

/// "1000000 kbps via eth0 (fast; threshold 500 kbps)". Nothing for an online
/// RSOP saved before lgp measured the link.
pub fn link_label(r: &Rsop) -> Option<String> {
    let Some(l) = &r.link else { return (!r.online).then(|| "unknown (offline)".to_owned()) };
    let speed = l.kbps.map(|k| format!("{k} kbps")).unwrap_or_else(|| "unknown speed".into());
    let via = l.device.as_deref().map(|d| format!(" via {d}")).unwrap_or_default();
    let verdict = if l.slow {
        format!("SLOW: {}", l.why_slow())
    } else if l.threshold_kbps == 0 {
        "fast; slow link detection is off".to_owned()
    } else {
        format!("fast; threshold {} kbps", l.threshold_kbps)
    };
    Some(format!("{speed}{via} ({verdict})"))
}

/// How often the daemon checks the domain for changes: computer results only.
pub fn change_watch_label(r: &Rsop) -> Option<String> {
    if r.scope != Scope::Machine {
        return None;
    }
    Some(match r.native.change_watch() {
        Some(1) => "every minute".to_owned(),
        Some(m) => format!("every {m} minutes"),
        None => "off".to_owned(),
    })
}

/// When user policy is refreshed, if a policy says so.
pub fn user_refresh_label(n: &NativeSettings) -> Option<String> {
    if n.user_refresh_disabled {
        Some("at logon only".into())
    } else {
        n.user_refresh_minutes.map(|m| format!("at logon, then every {m} minutes (plus up to {})", n.user_refresh_offset_minutes.unwrap_or(0)))
    }
}

/// An extension's status word; an extension that applied with warnings is "WARN".
pub fn status_label(x: &CseResult) -> &'static str {
    match x.status {
        CseStatus::Ok if !x.warnings.is_empty() => "WARN",
        CseStatus::Ok => "OK",
        CseStatus::NotApplicable => "N/A",
        CseStatus::Error => "ERROR",
    }
}

/// One line about an extension: its detail's first line, its only change, or a count.
pub fn cse_summary(x: &CseResult) -> String {
    match (&x.detail, x.changes.len()) {
        (Some(d), _) => d.lines().next().unwrap_or_default().to_owned(),
        (None, 0) => String::new(),
        (None, 1) => x.changes[0].clone(),
        (None, n) => format!("{n} changes"),
    }
}

pub fn state_label(s: PolicyState) -> &'static str {
    match s {
        PolicyState::Enabled => "Enabled",
        PolicyState::Disabled => "Disabled",
        PolicyState::NotConfigured => "Not Configured",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_paths::STATE_DIR;

    /// An RSOP saved by lgp 0.1.0-alpha.5, before slow link detection: no
    /// `link`, and no slow-link settings in `native`. It still loads, with the
    /// defaults: no link measured, no WWAN rule, no extension allowed across a
    /// slow link.
    #[test]
    fn an_rsop_from_before_slow_link_detection_loads() {
        let (_d, sys, _fake) = crate::sys::testing::sys();
        let old = r#"{
  "scope": "machine",
  "principal": "LINUX01$",
  "principal_dn": "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com",
  "time": "2026-12-10 09:00:00 +00:00",
  "online": true,
  "dc": "dc1.corp.example.com",
  "site": "Default-First-Site-Name",
  "applied": [],
  "denied": [],
  "extensions": [{ "id": "packages", "name": "Software", "status": "ok" }],
  "settings": [],
  "native": {
    "refresh_minutes": null,
    "refresh_offset_minutes": null,
    "background_refresh_disabled": false,
    "loopback_mode": 1
  },
  "errors": [],
  "dry_run": false
}"#;
        sys.write_file(format!("{STATE_DIR}/rsop/machine.json"), old.as_bytes(), 0o644).unwrap();
        let r = load(&sys, "machine").unwrap().unwrap();
        assert_eq!(r.link, None);
        assert_eq!(r.native.loopback_mode, Some(1));
        assert!(!r.native.slow_link_wwan);
        assert!(r.native.slow_link_allowed.is_empty());
        assert_eq!(r.extensions[0].status, CseStatus::Ok);
        // Online but never measured: no link line rather than a wrong one.
        let shown = render(&r, false);
        assert!(!shown.contains("Link to DC"), "{shown}");
    }

    /// REV-state-paths-1: a file in the results folder whose key `rsop_file`
    /// refuses (`.json`, `..json`, `...json`) is no result: `keys` and
    /// `load_all` pass over it instead of failing on it.
    #[test]
    fn a_result_name_rsop_file_refuses_is_skipped() {
        let (_d, sys, _fake) = crate::sys::testing::sys();
        let machine = r#"{"scope":"machine","principal":"LINUX01$","time":"2026-12-10 09:00:00 +00:00","online":true,"applied":[],"denied":[],"extensions":[],"settings":[]}"#;
        sys.write_file(format!("{STATE_DIR}/rsop/machine.json"), machine.as_bytes(), 0o644).unwrap();
        for stray in [".json", "..json", "...json"] {
            sys.write_file(format!("{STATE_DIR}/rsop/{stray}"), b"{", 0o644).unwrap();
        }
        assert_eq!(keys(&sys).unwrap(), ["machine"]);
        let all = load_all(&sys).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].principal, "LINUX01$");
    }

    /// #135: the computer's file holding a user's result, or a user's the
    /// computer's, is no result of that principal: an error naming the file,
    /// not a result shown (or applied) as another's.
    #[test]
    fn a_result_of_the_other_scope_does_not_read() {
        let (_d, sys, _fake) = crate::sys::testing::sys();
        let saved = |scope: &str| {
            format!(
                r#"{{"scope":"{scope}","principal":"x","time":"2026-12-10 09:00:00 +00:00","online":true,"applied":[],"denied":[],"extensions":[],"settings":[]}}"#
            )
        };
        for (key, right, wrong) in [("machine", "machine", "user"), ("user-jdoe", "user", "machine")] {
            let file = format!("{STATE_DIR}/rsop/{key}.json");
            sys.write_file(&file, saved(wrong).as_bytes(), 0o644).unwrap();
            let e = format!("{:#}", load(&sys, key).unwrap_err());
            assert!(e.starts_with(&format!("corrupt {file}: ")), "{e}");
            sys.write_file(&file, saved(right).as_bytes(), 0o644).unwrap();
            assert!(load(&sys, key).unwrap().is_some());
        }
    }
}
