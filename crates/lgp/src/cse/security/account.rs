//! Account Policies for local accounts: what a Windows member computer does with
//! the password and lockout policy of its GPOs.
//!
//! | Setting | Linux |
//! |---|---|
//! | Minimum password length, complexity | pwquality `minlen`, `minclass = 3` (written by [`crate::cse::pwquality`]) |
//! | Maximum / minimum password age | `PASS_MAX_DAYS` / `PASS_MIN_DAYS` in `/etc/login.defs`, and `chage -M` / `-m` for existing local accounts |
//! | Enforce password history | pam_pwhistory `remember` |
//! | Lockout threshold, reset counter after, lockout duration | pam_faillock `deny`, `fail_interval`, `unlock_time` |
//!
//! Safety rails: pam_faillock never counts domain (SSSD) users (`local_users_only`)
//! and never locks root (no `even_deny_root`); every PAM line lgp adds is optional
//! or guarded, so a missing module or file cannot refuse a logon. Password ages
//! change only accounts with a uid from `UID_MIN` to `UID_MAX` and a password
//! (locked and key-only accounts are left alone), never root or system accounts,
//! and **never expire a password**: a maximum age that the password is already
//! older than is not applied to that account (with a warning) until its password
//! changes, and is not undone if the old value would expire it.

use super::{Notes, SecState, Setting, ID};
use crate::cse::gpp::ItemOutcome;
use crate::cse::{header, CseCtx};
use crate::distro::Family;
use crate::pam_setup::{self, Presence, LGP_AUTHSELECT_PROFILE};
use crate::state::DesiredFile;
use crate::sys::{Cmd, Sys};
use crate::units;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;

pub const LOGIN_DEFS: &str = "/etc/login.defs";
pub const FAILLOCK_CONF: &str = "/etc/security/faillock.conf";
pub const PWHISTORY_CONF: &str = "/etc/security/pwhistory.conf";
/// A password age of "never", as Linux spells it.
pub const NEVER: i64 = 99999;

/// The account lockout policy, as pam_faillock takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lockout {
    pub deny: i64,
    /// Seconds (ResetLockoutCount minutes); pam_faillock's default when not set.
    pub fail_interval: Option<i64>,
    /// Seconds (LockoutDuration minutes); 0 = until an administrator unlocks it.
    pub unlock_time: Option<i64>,
}

/// The Account Policies that apply, from the merged `[System Access]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub min_length: Option<i64>,
    pub complexity: bool,
    /// Days; [`NEVER`] for "never expires" (0 or -1 on Windows).
    pub max_age: Option<i64>,
    pub min_age: Option<i64>,
    pub history: Option<i64>,
    pub lockout: Option<Lockout>,
}

impl Policy {
    pub fn from_settings(s: &[Setting]) -> Policy {
        let n = |k: &str| s.iter().find(|x| x.key.eq_ignore_ascii_case(k)).and_then(|x| x.number);
        Policy {
            min_length: n("MinimumPasswordLength").filter(|v| *v > 0).map(|v| v.min(256)),
            complexity: n("PasswordComplexity") == Some(1),
            max_age: n("MaximumPasswordAge").map(|v| if v <= 0 { NEVER } else { v.min(NEVER) }),
            min_age: n("MinimumPasswordAge").map(|v| v.clamp(0, NEVER)),
            history: n("PasswordHistorySize").filter(|v| *v > 0).map(|v| v.min(400)),
            lockout: n("LockoutBadCount").filter(|v| *v > 0).map(|deny| Lockout {
                deny: deny.min(999),
                fail_interval: n("ResetLockoutCount").filter(|v| *v > 0).map(|m| m.min(99999) * 60),
                unlock_time: n("LockoutDuration").map(|m| if m <= 0 { 0 } else { m.min(99999) * 60 }),
            }),
        }
    }
}

/// pwquality settings of the password policy (`minlen`, `minclass`), None when it sets none.
pub fn pwquality_lines(p: &Policy) -> Option<String> {
    let mut body = String::new();
    if let Some(n) = p.min_length {
        body.push_str(&format!("minlen = {n}\n"));
    }
    if p.complexity {
        // Three of the four character classes, as Windows; pwquality's usercheck
        // (on by default) refuses passwords that contain the user name.
        body.push_str("minclass = 3\n");
    }
    (!body.is_empty()).then_some(body)
}

/// Applies `p` and reverts what no longer applies. Returns the errors; each
/// part runs even when another failed.
pub fn apply(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes) -> Vec<String> {
    let mut errors = Vec::new();
    // Settings that turn something off (reported only when a GPO sets them).
    note(notes, "MinimumPasswordLength", ItemOutcome::Applied, "0: no minimum".into());
    note(notes, "PasswordComplexity", ItemOutcome::Applied, "disabled".into());
    note(notes, "PasswordHistorySize", ItemOutcome::Applied, "0: no history".into());
    note(notes, "LockoutBadCount", ItemOutcome::Applied, "0: accounts are never locked out".into());
    pwquality_notes(ctx, p, notes);
    if let Err(e) = login_defs(ctx, p, st, notes) {
        errors.push(format!("{LOGIN_DEFS}: {e:#}"));
    }
    if let Err(e) = aging(ctx, p, st, notes) {
        errors.push(format!("password ages: {e:#}"));
    }
    if let Err(e) = pam(ctx, p, st, notes) {
        errors.push(format!("PAM: {e:#}"));
    }
    errors
}

fn note(notes: &mut Notes, key: &str, outcome: ItemOutcome, detail: String) {
    notes.insert(key.to_ascii_lowercase(), (outcome, detail));
}

fn pwquality_notes(ctx: &CseCtx, p: &Policy, notes: &mut Notes) {
    let template = ctx.settings.policy("PasswordQuality");
    let over = |what: String| format!("overridden by the Linux policy \"Password quality for local accounts\" ({what}), which wins");
    if let Some(n) = p.min_length {
        let (o, d) = if template.enabled() {
            (ItemOutcome::Skipped, format!("{n}: {}", over(format!("minlen = {}", template.decimal("MinLength")))))
        } else {
            (ItemOutcome::Applied, format!("{n}: pwquality minlen = {n}"))
        };
        note(notes, "MinimumPasswordLength", o, d);
    }
    if p.complexity {
        let (o, d) = if template.enabled() {
            (ItemOutcome::Skipped, format!("enabled: {}", over(format!("minclass = {}", template.decimal("MinClasses")))))
        } else {
            (ItemOutcome::Applied, "enabled: pwquality minclass = 3".into())
        };
        note(notes, "PasswordComplexity", o, d);
    }
}

fn days(v: i64) -> String {
    if v >= NEVER {
        "never".into()
    } else {
        format!("{v} days")
    }
}

// ------------------------------------------------------------------ login.defs

/// The first line of `text` that sets `key` (not a comment): its index and value.
fn defs_line(text: &str, key: &str) -> Option<(usize, String)> {
    text.lines().enumerate().find_map(|(i, l)| {
        let mut w = l.split_whitespace();
        (w.next() == Some(key)).then(|| (i, w.next().unwrap_or_default().to_owned()))
    })
}

/// A number from login.defs, or `default`.
fn defs_number(text: &str, key: &str, default: i64) -> i64 {
    defs_line(text, key).and_then(|(_, v)| v.parse().ok()).unwrap_or(default)
}

/// `text` with the first line that sets `key` replaced by `line` (None: removed);
/// `line` is appended when no line sets it.
pub fn set_defs_line(text: &str, key: &str, line: Option<&str>) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    match (defs_line(text, key), line) {
        (Some((i, _)), Some(l)) => lines[i] = l.to_owned(),
        (Some((i, _)), None) => {
            lines.remove(i);
        }
        (None, Some(l)) => lines.push(l.to_owned()),
        (None, None) => {}
    }
    lines.join("\n") + "\n"
}

/// `PASS_MAX_DAYS` and `PASS_MIN_DAYS`, edited in place; the line each had before
/// is kept in the state and put back when the setting goes.
fn login_defs(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes) -> Result<()> {
    let wanted = [("PASS_MAX_DAYS", p.max_age), ("PASS_MIN_DAYS", p.min_age)];
    let Some(original) = ctx.sys.read_string_opt(LOGIN_DEFS)? else {
        st.login_defs.clear();
        for (key, v) in wanted {
            if v.is_some() {
                let setting = if key == "PASS_MAX_DAYS" { "MaximumPasswordAge" } else { "MinimumPasswordAge" };
                note(notes, setting, ItemOutcome::Skipped, format!("{LOGIN_DEFS} does not exist"));
            }
        }
        return Ok(());
    };
    let mut text = original.clone();
    for (key, v) in wanted {
        match v {
            Some(v) => {
                let current = defs_line(&text, key);
                if current.as_ref().map(|(_, c)| c.as_str()) == Some(v.to_string().as_str()) {
                    continue;
                }
                let before = current.map(|(i, _)| text.lines().nth(i).unwrap_or_default().to_owned());
                st.login_defs.entry(key.to_owned()).or_insert(before);
                text = set_defs_line(&text, key, Some(&format!("{key}\t{v}")));
            }
            None => {
                if let Some(before) = st.login_defs.remove(key) {
                    text = set_defs_line(&text, key, before.as_deref());
                }
            }
        }
    }
    if text != original {
        let mode = std::fs::metadata(ctx.sys.path(LOGIN_DEFS)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
        ctx.sys.write_file(LOGIN_DEFS, text.as_bytes(), mode)?;
        ctx.changes.push(format!("edited {LOGIN_DEFS} (PASS_MAX_DAYS, PASS_MIN_DAYS)"));
    }
    Ok(())
}

// ------------------------------------------------------------- password ages

/// What a local account's password ages were before lgp changed them: the
/// `/etc/shadow` fields as written (`""` = not set); None = not changed by lgp.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Aging {
    pub min: Option<String>,
    pub max: Option<String>,
}

/// A local account from /etc/passwd and /etc/shadow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    /// Has a password: not locked (`!`), disabled (`*`) or empty. Accounts without
    /// one log on by key, if at all; an expired password would lock them out.
    pub has_password: bool,
    /// Days since 1970 of the last password change; None when aging is off.
    pub last_change: Option<i64>,
    pub min: String,
    pub max: String,
}

/// Local accounts that have a shadow entry, in /etc/passwd order.
pub fn local_accounts(passwd: &str, shadow: &str) -> Vec<Account> {
    let shadow: Vec<Vec<&str>> = shadow.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 5).collect();
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid: u32 = f.get(2)?.parse().ok()?;
            let s = shadow.iter().find(|s| s[0] == f[0])?;
            let hash = s[1];
            Some(Account {
                name: f[0].to_owned(),
                uid,
                has_password: !hash.is_empty() && !hash.starts_with('!') && !hash.starts_with('*'),
                last_change: s[2].parse().ok(),
                min: s[3].to_owned(),
                max: s[4].to_owned(),
            })
        })
        .collect()
}

/// Whether a maximum age of `max` days expires the password now.
pub fn expires_now(last_change: Option<i64>, max: i64, today: i64) -> bool {
    // A last change of 0 means "must change at next logon" already.
    max < NEVER && last_change.is_some_and(|d| d > 0 && today - d >= max)
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86400).unwrap_or(0)
}

/// `chage -m`/`-M` for the local accounts the policy covers: uid from UID_MIN to
/// UID_MAX (never root or a system account) with a password. Each account's
/// previous values are recorded and put back when the setting goes.
fn aging(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes) -> Result<()> {
    if p.max_age.is_none() && p.min_age.is_none() && st.aging.is_empty() {
        return Ok(());
    }
    let defs = ctx.sys.read_string_opt(LOGIN_DEFS)?.unwrap_or_default();
    let (uid_min, uid_max) = (defs_number(&defs, "UID_MIN", 1000).max(1), defs_number(&defs, "UID_MAX", 60000));
    let passwd = ctx.sys.read_string_opt("/etc/passwd")?.unwrap_or_default();
    let shadow = ctx.sys.read_string_opt("/etc/shadow")?.unwrap_or_default();
    let accounts = local_accounts(&passwd, &shadow);
    let covered = |a: &Account| a.has_password && a.uid != 0 && a.name != "root" && i64::from(a.uid) >= uid_min && i64::from(a.uid) <= uid_max;
    let today = today();
    let have_chage = ctx.sys.have("chage");
    let (mut changed, mut too_old, mut kept, mut failed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());

    let mut names: Vec<String> = accounts.iter().filter(|a| covered(a)).map(|a| a.name.clone()).collect();
    names.extend(st.aging.keys().filter(|n| !names.contains(n)).cloned().collect::<Vec<_>>());
    for name in names {
        let Some(a) = accounts.iter().find(|a| a.name == name) else {
            // The account is gone: nothing to put back.
            st.aging.remove(&name);
            continue;
        };
        let (want_min, want_max) = if covered(a) { (p.min_age, p.max_age) } else { (None, None) };
        let mut rec = st.aging.get(&name).cloned().unwrap_or_default();
        let mut args: Vec<String> = Vec::new();
        match want_min {
            Some(m) if a.min != m.to_string() => {
                rec.min.get_or_insert(a.min.clone());
                args.extend(["-m".into(), m.to_string()]);
            }
            Some(_) => {}
            None => {
                if let Some(before) = rec.min.take().filter(|b| *b != a.min) {
                    args.extend(["-m".into(), if before.is_empty() { "-1".into() } else { before }]);
                }
            }
        }
        match want_max {
            Some(m) if a.max != m.to_string() => {
                if expires_now(a.last_change, m, today) {
                    too_old.push(name.clone());
                } else {
                    rec.max.get_or_insert(a.max.clone());
                    args.extend(["-M".into(), m.to_string()]);
                }
            }
            Some(_) => {}
            None => {
                if let Some(before) = rec.max.take().filter(|b| *b != a.max) {
                    if expires_now(a.last_change, before.parse().unwrap_or(NEVER), today) {
                        // Putting the old maximum back would expire the password: lgp forgets it.
                        kept.push(format!("{name} (maximum {before} days)"));
                    } else {
                        args.extend(["-M".into(), if before.is_empty() { "-1".into() } else { before }]);
                    }
                }
            }
        }
        if !args.is_empty() {
            if !have_chage {
                failed.push(format!("{name}: chage is not installed"));
                continue;
            }
            let shown = format!("chage {} {name}", args.join(" "));
            let out = ctx.sys.exec(Cmd::new("chage").args(args).arg("--").arg(&name))?;
            if !out.ok() {
                // The record stays as it was: the next refresh tries again.
                failed.push(format!("`{shown}`: {}", out.error_text()));
                continue;
            }
            changed.push(name.clone());
        }
        if rec == Aging::default() {
            st.aging.remove(&name);
        } else {
            st.aging.insert(name, rec);
        }
    }

    if !changed.is_empty() {
        ctx.changes.push(format!("changed the password ages of {}", changed.join(", ")));
    }
    if !kept.is_empty() {
        ctx.warnings
            .push(format!("left the maximum password age of {} as it is: putting the old value back would expire the password at once", kept.join(", ")));
    }
    if let Some(m) = p.max_age {
        let mut d = format!("{}: PASS_MAX_DAYS {m}, chage -M {m} for local accounts with a password", days(m));
        if !too_old.is_empty() {
            let w = format!(
                "{} kept the maximum password age they had: their password is older than {m} days, so the new maximum would expire it at once; \
                 it applies once they change their password (or run `chage -M {m} <user>`)",
                too_old.join(", ")
            );
            d.push_str(&format!("; {w}"));
            ctx.warnings.push(format!("Maximum password age: {w}"));
        }
        note(notes, "MaximumPasswordAge", ItemOutcome::Applied, d);
    }
    if let Some(m) = p.min_age {
        note(notes, "MinimumPasswordAge", ItemOutcome::Applied, format!("{m} days: PASS_MIN_DAYS {m}, chage -m {m} for local accounts with a password"));
    }
    if !failed.is_empty() {
        anyhow::bail!("{}", failed.join("; "));
    }
    Ok(())
}

// ----------------------------------------------------------------------- PAM

/// `/etc/security/faillock.conf` for the lockout policy. Never `even_deny_root`.
pub fn faillock_conf(l: &Lockout) -> String {
    let mut s = header("#", "account lockout for local accounts (Security Settings > Account Policies)");
    s.push_str(&format!("deny = {}\n", l.deny));
    if let Some(i) = l.fail_interval {
        s.push_str(&format!("fail_interval = {i}\n"));
    }
    if let Some(u) = l.unlock_time {
        s.push_str(&format!("unlock_time = {u}\n"));
    }
    s.push_str("# Domain (SSSD) users follow the domain's lockout policy on the domain controllers.\nlocal_users_only\n");
    s
}

/// `/etc/security/pwhistory.conf` for the password history policy (RedHat family,
/// where authselect's line takes no `remember`).
pub fn pwhistory_conf(remember: i64) -> String {
    format!("{}remember = {remember}\n", header("#", "password history (Security Settings > Account Policies)"))
}

fn lockout_note(notes: &mut Notes, p: &Policy) {
    let Some(l) = &p.lockout else {
        for k in ["ResetLockoutCount", "LockoutDuration"] {
            note(notes, k, ItemOutcome::Skipped, "applies only with an account lockout threshold".into());
        }
        return;
    };
    note(notes, "LockoutBadCount", ItemOutcome::Applied, format!("{}: pam_faillock deny = {} (local accounts; never root)", l.deny, l.deny));
    if let Some(i) = l.fail_interval {
        note(notes, "ResetLockoutCount", ItemOutcome::Applied, format!("{} minutes: fail_interval = {i}", i / 60));
    }
    match l.unlock_time {
        Some(0) => {
            note(notes, "LockoutDuration", ItemOutcome::Applied, "until an administrator unlocks it: unlock_time = 0 (`faillock --user <name> --reset`)".into())
        }
        Some(u) => note(notes, "LockoutDuration", ItemOutcome::Applied, format!("{} minutes: unlock_time = {u}", u / 60)),
        None => {}
    }
}

/// Marks the lockout and history settings not applied, with why.
fn pam_not_applied(notes: &mut Notes, p: &Policy, lockout: bool, history: bool, why: &str) {
    if lockout && p.lockout.is_some() {
        for k in ["LockoutBadCount", "ResetLockoutCount", "LockoutDuration"] {
            if let Some((o, d)) = notes.get_mut(&k.to_ascii_lowercase()) {
                *o = ItemOutcome::Skipped;
                *d = format!("not applied: {why}");
            }
        }
    }
    if history && p.history.is_some() {
        note(notes, "PasswordHistorySize", ItemOutcome::Skipped, format!("not applied: {why}"));
    }
}

/// pam_faillock and pam_pwhistory: lgp's pam-auth-update profiles on Debian,
/// the `with-faillock` and `with-pwhistory` features of lgp's authselect profile on
/// the RedHat family. PAM lines go before their files on the way out, after them
/// on the way in.
fn pam(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes) -> Result<()> {
    lockout_note(notes, p);
    if let Some(n) = p.history {
        note(notes, "PasswordHistorySize", ItemOutcome::Applied, format!("{n}: pam_pwhistory remember = {n}"));
    }
    match ctx.distro.family {
        Family::Debian if ctx.sys.have("pam-auth-update") => pam_debian(ctx, p, notes),
        Family::RedHat if pam_setup::uses_authselect(ctx.sys, ctx.distro) => pam_authselect(ctx, p, st, notes),
        _ => {
            st.authselect_features.clear();
            pam_not_applied(
                notes,
                p,
                true,
                true,
                "lgp sets up PAM for this only with pam-auth-update (Debian, Ubuntu) or authselect (RHEL, Rocky, Alma, Fedora)",
            );
            ctx.sync_files(&[])?;
            Ok(())
        }
    }
}

fn profile_path(name: &str) -> String {
    format!("{}/{name}", units::PAM_CONFIGS_DIR)
}

fn pam_auth_update(sys: &Sys, action: &str, names: &[String]) -> Result<crate::sys::CmdOut> {
    sys.exec(Cmd::new("pam-auth-update").arg(action).args(names.iter().cloned()).env("DEBIAN_FRONTEND", "noninteractive"))
}

fn pam_debian(ctx: &mut CseCtx, p: &Policy, notes: &mut Notes) -> Result<()> {
    let mut profiles: Vec<(String, String)> = Vec::new();
    let mut desired = Vec::new();
    if let Some(l) = &p.lockout {
        for (name, text) in [units::DEBIAN_FAILLOCK_PROFILE, units::DEBIAN_FAILLOCK_AUTHFAIL_PROFILE] {
            profiles.push((name.to_owned(), text.to_owned()));
        }
        desired.push(DesiredFile::new(FAILLOCK_CONF, faillock_conf(l), 0o644));
    }
    if let Some(n) = p.history {
        let (name, text) = units::debian_pwhistory_profile(n as u32);
        profiles.push((name.to_owned(), text));
    }

    // Out first: a profile no longer wanted leaves /etc/pam.d before its file and
    // faillock.conf go. If it does not, both stay, and the next refresh tries again.
    let prefix = format!("{}/", units::PAM_CONFIGS_DIR);
    let stale: Vec<(String, String)> = ctx
        .state
        .owned_by(ID)
        .into_iter()
        .filter_map(|path| path.strip_prefix(&prefix).map(str::to_owned))
        .filter(|name| !profiles.iter().any(|(n, _)| n == name))
        .map(|name| {
            let text = ctx.sys.read_string_opt(profile_path(&name)).ok().flatten().unwrap_or_default();
            (name, text)
        })
        .collect();
    if !stale.is_empty() {
        let names: Vec<String> = stale.iter().map(|(n, _)| n.clone()).collect();
        let out = pam_auth_update(ctx.sys, "--remove", &names)?;
        let mut still = Vec::new();
        for (name, text) in &stale {
            if !out.ok() || (!ctx.sys.dry_run && pam_setup::debian_profile_presence(ctx.sys, text)? != Presence::Absent) {
                still.push(name.clone());
                desired.push(DesiredFile::new(profile_path(name), text.clone(), 0o644));
            }
        }
        if still.is_empty() {
            ctx.changes.push(format!("removed {} from PAM (pam-auth-update)", names.join(", ")));
        } else {
            let keep_conf = still.iter().any(|n| n.starts_with("lgp-faillock"));
            if keep_conf && !desired.iter().any(|d| d.path == FAILLOCK_CONF) {
                if let Some(text) = ctx.sys.read_opt(FAILLOCK_CONF)? {
                    desired.push(DesiredFile::new(FAILLOCK_CONF, text, 0o644));
                }
            }
            ctx.warnings.push(format!(
                "`pam-auth-update --remove {}` did not take lgp's lines out of /etc/pam.d/common-* ({}); they stay, and the next refresh tries again",
                still.join(" "),
                if out.ok() { "local changes there stop it; see `pam-auth-update --force`".to_owned() } else { out.error_text() }
            ));
        }
    }

    let before: Vec<Option<Vec<u8>>> = profiles.iter().map(|(n, _)| ctx.sys.read_opt(profile_path(n)).ok().flatten()).collect();
    for (name, text) in &profiles {
        desired.push(DesiredFile::new(profile_path(name), text.clone(), 0o644));
    }
    ctx.sync_files(&desired)?;

    if profiles.is_empty() {
        return Ok(());
    }
    let mut stale_lines = false;
    for ((_, text), old) in profiles.iter().zip(&before) {
        stale_lines |= old.as_deref() != Some(text.as_bytes()) || pam_setup::debian_profile_presence(ctx.sys, text)? != Presence::Active;
    }
    if !stale_lines {
        return Ok(());
    }
    let names: Vec<String> = profiles.iter().map(|(n, _)| n.clone()).collect();
    let out = pam_auth_update(ctx.sys, "--enable", &names)?;
    let missing: Vec<&str> = if ctx.sys.dry_run {
        Vec::new()
    } else {
        let mut m = Vec::new();
        for (name, text) in &profiles {
            if pam_setup::debian_profile_presence(ctx.sys, text)? != Presence::Active {
                m.push(name.as_str());
            }
        }
        m
    };
    if out.ok() && missing.is_empty() {
        ctx.changes.push(format!("enabled {} in PAM (pam-auth-update)", names.join(", ")));
        return Ok(());
    }
    let why = if out.ok() {
        format!("pam-auth-update did not add {} to /etc/pam.d/common-* (local changes there stop it; see `pam-auth-update --force`)", missing.join(", "))
    } else {
        format!("`pam-auth-update --enable {}` failed: {}", names.join(" "), out.error_text())
    };
    ctx.warnings.push(why.clone());
    let lockout_missing = !out.ok() || missing.iter().any(|n| n.starts_with("lgp-faillock"));
    let history_missing = !out.ok() || missing.contains(&"lgp-pwhistory");
    pam_not_applied(notes, p, lockout_missing, history_missing, &why);
    Ok(())
}

fn pam_authselect(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes) -> Result<()> {
    let current = pam_setup::authselect_current(ctx.sys)?.unwrap_or_default();
    let ours = current.first().map(String::as_str) == Some(LGP_AUTHSELECT_PROFILE);
    if !ours {
        // The features lgp enabled belong to its profile, which is no longer selected.
        st.authselect_features.clear();
        pam_not_applied(notes, p, true, true, &format!("PAM is not set up by lgp's authselect profile ({LGP_AUTHSELECT_PROFILE})"));
        ctx.sync_files(&[])?;
        return Ok(());
    }
    let available = ctx.sys.query(Cmd::new("authselect").args(["list-features", LGP_AUTHSELECT_PROFILE]))?;
    let available: Vec<&str> = available.stdout.split_whitespace().collect();
    let mut wanted: Vec<&str> = Vec::new();
    let mut desired = Vec::new();
    for (feature, set, lockout) in [("with-faillock", p.lockout.is_some(), true), ("with-pwhistory", p.history.is_some(), false)] {
        if !set {
            continue;
        }
        if available.contains(&feature) {
            wanted.push(feature);
        } else {
            pam_not_applied(notes, p, lockout, !lockout, &format!("lgp's authselect profile has no {feature} feature (authselect too old)"));
        }
    }
    // The profile's pam_faillock lines guarded before the feature can be on; with a
    // line lgp cannot guard, the feature stays off (or goes off below).
    if wanted.contains(&"with-faillock") {
        let edited = pam_setup::guard_authselect_profile(ctx.sys)?;
        if !edited.is_empty() {
            ctx.sys.exec_ok(Cmd::new("authselect").arg("apply-changes"))?;
            ctx.changes.push(format!("guarded the pam_faillock lines of {}", edited.join(", ")));
        }
        let unguarded = if ctx.sys.dry_run { Vec::new() } else { pam_setup::unguarded_faillock_lines(ctx.sys)? };
        if !unguarded.is_empty() {
            let why =
                format!("lgp cannot guard these pam_faillock lines of its authselect profile, so it does not enable with-faillock: {}", unguarded.join("; "));
            ctx.warnings.push(why.clone());
            pam_not_applied(notes, p, true, false, &why);
            wanted.retain(|f| *f != "with-faillock");
        }
    }

    // Out first: features lgp enabled and no longer wants.
    let mut held: Vec<String> = Vec::new();
    for feature in st.authselect_features.clone() {
        if wanted.contains(&feature.as_str()) {
            continue;
        }
        if current.contains(&feature) {
            let out = ctx.sys.exec(Cmd::new("authselect").args(["disable-feature", &feature]))?;
            if !out.ok() {
                ctx.warnings.push(format!("`authselect disable-feature {feature}` failed, so it stays and the next refresh tries again: {}", out.error_text()));
                held.push(feature);
                continue;
            }
            ctx.changes.push(format!("disabled the authselect feature {feature}"));
        }
        st.authselect_features.retain(|f| *f != feature);
    }
    if let Some(l) = &p.lockout {
        if wanted.contains(&"with-faillock") {
            desired.push(DesiredFile::new(FAILLOCK_CONF, faillock_conf(l), 0o644));
        }
    }
    if let Some(n) = p.history {
        if wanted.contains(&"with-pwhistory") {
            desired.push(DesiredFile::new(PWHISTORY_CONF, pwhistory_conf(n), 0o644));
        }
    }
    for (feature, path) in [("with-faillock", FAILLOCK_CONF), ("with-pwhistory", PWHISTORY_CONF)] {
        if held.iter().any(|f| f == feature) && !desired.iter().any(|d| d.path == path) {
            if let Some(text) = ctx.sys.read_opt(path)? {
                desired.push(DesiredFile::new(path, text, 0o644));
            }
        }
    }
    ctx.sync_files(&desired)?;
    if wanted.is_empty() {
        return Ok(());
    }

    // In: the features on, after their files.
    for feature in wanted {
        if current.iter().any(|c| c == feature) {
            continue;
        }
        let out = ctx.sys.exec(Cmd::new("authselect").args(["enable-feature", feature]))?;
        if !out.ok() {
            let why = format!("`authselect enable-feature {feature}` failed: {}", out.error_text());
            ctx.warnings.push(why.clone());
            pam_not_applied(notes, p, feature == "with-faillock", feature == "with-pwhistory", &why);
            continue;
        }
        ctx.changes.push(format!("enabled the authselect feature {feature}"));
        if !st.authselect_features.iter().any(|f| f == feature) {
            st.authselect_features.push(feature.to_owned());
        }
    }
    Ok(())
}
