//! Account Policies for local accounts: what a Windows member computer does with
//! the password and lockout policy of its GPOs.
//!
//! | Setting | Linux |
//! |---|---|
//! | Minimum password length, complexity | pwquality `minlen`, `minclass = 3` (written by [`crate::cse::pwquality`]) |
//! | Maximum / minimum password age | `PASS_MAX_DAYS` / `PASS_MIN_DAYS` in `/etc/login.defs`, or where there is none (openSUSE) in `/etc/login.defs.d/60-lgp.defs` (new accounts); `chage -M` / `-m` for existing local accounts only with the Linux policy "Apply password age policy to existing local accounts"; no minimum where chage has no `-m` (shadow-utils 4.20) |
//! | Enforce password history | pam_pwhistory `remember` |
//! | Lockout threshold, reset counter after, lockout duration | pam_faillock `deny`, `fail_interval`, `unlock_time` |
//! | Allow Administrator account lockout | without it, `admin_group` (sudo or wheel) is never locked |
//!
//! Safety rails: pam_faillock never counts domain (SSSD) users (`local_users_only`),
//! never locks root (no `even_deny_root`) and, unless the GPO allows Administrator
//! lockout, never locks the local administrators (`admin_group`). The PAM lines lgp
//! writes itself are optional or guarded, so a missing module or file cannot refuse a
//! logon; on the RedHat family lgp rewrites only the exact pam_faillock lines of
//! authselect's profile that way, and leaves authselect's `requisite` pam_pwhistory line
//! (local users only, password changes only) as it is. Existing accounts' password ages
//! change only on request, only for accounts with a uid from `UID_MIN` to `UID_MAX` and a
//! password, never root or system accounts, never an account whose password never
//! expires, and **never so that a password expires** within `PASS_WARN_AGE` days: such an
//! account is named and keeps its maximum until its password changes; a revert that
//! would expire it leaves the current value.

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
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

pub const LOGIN_DEFS: &str = "/etc/login.defs";
/// openSUSE Tumbleweed and Leap 16 have no /etc/login.defs: shadow-utils reads
/// /usr/etc/login.defs, then the drop-ins of this directory.
pub const LOGIN_DEFS_DIR: &str = "/etc/login.defs.d";
/// lgp's drop-in there, written only when there is no /etc/login.defs.
pub const LOGIN_DEFS_DROPIN: &str = "/etc/login.defs.d/60-lgp.defs";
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
    /// "Allow Administrator account lockout": the local administrators can be locked out too.
    pub admin_lockout: bool,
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
                // GPMC writes -1 for "until an administrator unlocks it"; 0 means the same on Windows.
                unlock_time: n("LockoutDuration").map(|m| if m <= 0 { 0 } else { m.min(99999) * 60 }),
            }),
            admin_lockout: n("AllowAdministratorLockout") == Some(1),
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
    migrate_login_defs(ctx.sys, st);
    let min_kept = min_age_kept(ctx, p, st);
    let defs = defs_file(ctx.sys);
    if let Err(e) = login_defs(ctx, p, st, notes, min_kept, defs) {
        errors.push(format!("{}: {e:#}", defs.unwrap_or(LOGIN_DEFS)));
    }
    if let Err(e) = aging(ctx, p, st, notes, min_kept, defs.is_some()) {
        errors.push(format!("password ages: {e:#}"));
    }
    if let Some(file) = defs {
        overridden_ages(ctx, p, notes, min_kept, file);
    }
    if let Err(e) = pam(ctx, p, st, notes) {
        errors.push(format!("PAM: {e:#}"));
    }
    errors
}

fn note(notes: &mut Notes, key: &str, outcome: ItemOutcome, detail: String) {
    notes.insert(key.to_ascii_lowercase(), (outcome, detail));
}

/// The PAM password stacks that would run pam_pwquality.
const PASSWORD_STACKS: [&str; 4] = ["/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/passwd"];

/// Whether a PAM password stack runs pam_pwquality (Ubuntu and Debian servers
/// without libpam-pwquality do not: the settings are then written but not enforced).
pub fn pwquality_enforced(sys: &Sys) -> bool {
    PASSWORD_STACKS
        .iter()
        .any(|f| sys.read_string_opt(f).ok().flatten().is_some_and(|t| t.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("pam_pwquality.so"))))
}

/// What puts pam_pwquality in the password stack: Debian's package does it
/// through pam-auth-update; Arch has neither the module (libpwquality) nor the line.
fn pwquality_fix(family: Family) -> &'static str {
    match family {
        Family::Debian => "install libpam-pwquality",
        Family::Arch => "install libpwquality and add `password requisite pam_pwquality.so retry=3` before pam_unix.so in /etc/pam.d/system-auth",
        _ => "add pam_pwquality.so to the PAM password stack",
    }
}

fn pwquality_notes(ctx: &mut CseCtx, p: &Policy, notes: &mut Notes) {
    let template = ctx.settings.policy("PasswordQuality");
    let over = |what: String| format!("overridden by the Linux policy \"Password quality for local accounts\" ({what}), which wins");
    let unenforced = if (p.min_length.is_some() || p.complexity) && !template.enabled() && !pwquality_enforced(ctx.sys) {
        let why = format!("written, but not enforced: pam_pwquality is not in the PAM password stack ({})", pwquality_fix(ctx.distro.family));
        ctx.warnings.push(format!("Password Policy: {why}"));
        format!("; {why}")
    } else {
        String::new()
    };
    if let Some(n) = p.min_length {
        let (o, d) = if template.enabled() {
            (ItemOutcome::Skipped, format!("{n}: {}", over(format!("minlen = {}", template.decimal("MinLength")))))
        } else {
            (ItemOutcome::Applied, format!("{n}: pwquality minlen = {n}{unenforced}"))
        };
        note(notes, "MinimumPasswordLength", o, d);
    }
    if p.complexity {
        let (o, d) = if template.enabled() {
            (ItemOutcome::Skipped, format!("enabled: {}", over(format!("minclass = {}", template.decimal("MinClasses")))))
        } else {
            (ItemOutcome::Applied, format!("enabled: pwquality minclass = 3{unenforced}"))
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

/// The line of `text` that sets `key` (not a comment): its index and value. The
/// last one, which is the one shadow-utils' getdef uses.
fn defs_line(text: &str, key: &str) -> Option<(usize, String)> {
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let mut w = l.split_whitespace();
            (w.next() == Some(key)).then(|| (i, w.next().unwrap_or_default().to_owned()))
        })
        .last()
}

/// A number from login.defs, or `default`.
fn defs_number(text: &str, key: &str, default: i64) -> i64 {
    defs_line(text, key).and_then(|(_, v)| v.parse().ok()).unwrap_or(default)
}

/// `text` with the line that sets `key` (the last, the one in effect) replaced by
/// `line` (None: removed); `line` is appended, so it is the last, when no line sets it.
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

/// Whether this system keeps a minimum password age. shadow-utils 4.20 (Fedora 45)
/// has none: its chage has no `-m` (`--mindays`), `passwd -n` is gone and useradd
/// leaves the field empty whatever `PASS_MIN_DAYS` says. Asked (`chage --help`) only
/// when a minimum is set or lgp has one to put back; true when it cannot tell.
fn min_age_kept(ctx: &CseCtx, p: &Policy, st: &SecState) -> bool {
    let needed = p.min_age.is_some() || st.defs.values().any(|keys| keys.contains_key("PASS_MIN_DAYS")) || st.aging.values().any(|a| a.min.is_some());
    if !needed || !ctx.sys.have("chage") {
        return true;
    }
    match ctx.sys.exec(Cmd::new("chage").arg("--help")) {
        Ok(out) => {
            let usage = format!("{}{}", out.stdout, out.stderr);
            !usage.contains("--maxdays") || usage.contains("--mindays")
        }
        Err(_) => true,
    }
}

/// The file lgp sets the password ages of new accounts in: `/etc/login.defs`, else
/// its drop-in in `/etc/login.defs.d` (openSUSE: shadow-utils reads the vendor
/// `/usr/etc/login.defs`, then that directory); None when there is neither.
fn defs_file(sys: &Sys) -> Option<&'static str> {
    if sys.exists(LOGIN_DEFS) {
        Some(LOGIN_DEFS)
    } else if std::fs::metadata(sys.path(LOGIN_DEFS_DIR)).is_ok_and(|m| m.is_dir()) {
        Some(LOGIN_DEFS_DROPIN)
    } else {
        None
    }
}

/// login.defs as shadow-utils reads it, for `UID_MIN`, `UID_MAX` and `PASS_WARN_AGE`:
/// `/etc/login.defs` (else openSUSE's `/usr/etc/login.defs`), then, where shadow-utils
/// reads them (it does where the vendor's file is in `/usr/etc`, or there is no
/// `/etc/login.defs`), the [`dropins`], an administrator's `UID_MIN` among them.
pub fn login_defs_text(sys: &Sys) -> String {
    let mut text = sys.read_etc_or_vendor(LOGIN_DEFS).ok().flatten().map(|(_, t)| t).unwrap_or_default();
    if !sys.exists(LOGIN_DEFS) || sys.exists(format!("/usr{LOGIN_DEFS}")) {
        for p in dropins(sys) {
            text.push('\n');
            text.push_str(&sys.read_string_opt(&p).ok().flatten().unwrap_or_default());
        }
    }
    text
}

/// The login.defs drop-ins in the order openSUSE's shadow-utils (its libeconf) reads them
/// after the main file: those of `/usr/etc/login.defs.d` by name, then those of
/// `/etc/login.defs.d`, a name in both only from `/etc`. The last value wins.
fn dropins(sys: &Sys) -> Vec<String> {
    let names = |dir: &str| {
        let mut names: Vec<String> = std::fs::read_dir(sys.path(dir))
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".defs")).collect())
            .unwrap_or_default();
        names.sort();
        names
    };
    let etc = names(LOGIN_DEFS_DIR);
    let vendor = format!("/usr{LOGIN_DEFS_DIR}");
    let mut paths: Vec<String> = names(&vendor).into_iter().filter(|n| !etc.contains(n)).map(|n| format!("{vendor}/{n}")).collect();
    paths.extend(etc.into_iter().map(|n| format!("{LOGIN_DEFS_DIR}/{n}")));
    paths
}

/// The login.defs drop-in that has the last word on `key` over lgp's `file` ([`defs_file`]),
/// with the value it sets; None when no later one sets it ([`dropins`] says the order). Other
/// families than SUSE read no drop-in, unless there is only that directory to read ([`defs_file`]).
fn later_dropin(ctx: &CseCtx, file: &str, key: &str) -> Option<(String, String)> {
    if file != LOGIN_DEFS_DROPIN && ctx.distro.family != Family::Suse {
        return None;
    }
    let mut paths = dropins(ctx.sys);
    if let Some(own) = paths.iter().position(|p| p == file) {
        paths.drain(..=own);
    }
    paths.into_iter().rev().find_map(|p| {
        let text = ctx.sys.read_string_opt(&p).ok().flatten()?;
        defs_line(&text, key).map(|(_, v)| (p, v))
    })
}

/// Corrects the notes of the password ages another login.defs drop-in overrides
/// ([`later_dropin`]): new accounts get that file's value, not the GPO's. The file is the
/// administrator's, so lgp names it and leaves it as it is.
fn overridden_ages(ctx: &mut CseCtx, p: &Policy, notes: &mut Notes, min_kept: bool, file: &str) {
    let existing = ctx.settings.policy(EXISTING_ACCOUNTS_POLICY).enabled();
    for (setting, name, key, age) in [
        ("MaximumPasswordAge", "Maximum password age", "PASS_MAX_DAYS", p.max_age),
        ("MinimumPasswordAge", "Minimum password age", "PASS_MIN_DAYS", p.min_age.filter(|_| min_kept)),
    ] {
        let Some(age) = age else { continue };
        let Some((by, value)) = later_dropin(ctx, file, key).filter(|(_, v)| *v != age.to_string()) else { continue };
        let why = format!("{by}, read after {file}, sets {key} {value}: new accounts get that, not {age}; take {key} out of {by}");
        ctx.warnings.push(format!("{name}: {why}"));
        if let Some((outcome, detail)) = notes.get_mut(&setting.to_ascii_lowercase()) {
            // Existing accounts still got the age with that Linux policy.
            if existing {
                detail.push_str(&format!("; {why}"));
            } else {
                *outcome = ItemOutcome::Skipped;
                *detail = format!("{}: {why}", days(age));
            }
        }
    }
}

/// The first line of lgp's drop-in: what tells it from a file of the administrator's.
const DROPIN_HEADER: &str = "# Written by lgp: the password ages of the GPOs' Password Policy, for new accounts.\n";

/// Gives keys saved without their file (`SecState::login_defs`) the file they were set
/// in: lgp's drop-in when it is there (only lgp writes it), else `/etc/login.defs`.
pub fn migrate_login_defs(sys: &Sys, st: &mut SecState) {
    if st.login_defs.is_empty() {
        return;
    }
    let file = if sys.exists(LOGIN_DEFS_DROPIN) { LOGIN_DEFS_DROPIN } else { LOGIN_DEFS };
    let keys = std::mem::take(&mut st.login_defs);
    let saved = st.defs.entry(file.to_owned()).or_default();
    for (key, before) in keys {
        saved.entry(key).or_insert(before);
    }
}

/// `PASS_MAX_DAYS` and `PASS_MIN_DAYS` in `file` ([`defs_file`]), edited in place;
/// the line each had before is kept in the state, per file, and put back when the
/// setting goes. A file lgp set keys in that is no longer the one shadow-utils reads
/// for them (the administrator made or deleted `/etc/login.defs`) gets its own lines
/// back; lgp's ages leave its drop-in whenever that is not the file in use (left
/// behind, they would override `/etc/login.defs`), and the drop-in goes when it then
/// sets nothing. `PASS_MIN_DAYS` only where the
/// system keeps a minimum age (`min_kept`).
fn login_defs(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes, min_kept: bool, file: Option<&str>) -> Result<()> {
    let stale: Vec<String> = st.defs.keys().filter(|f| Some(f.as_str()) != file).cloned().collect();
    let dropin_restored = stale.iter().any(|f| f == LOGIN_DEFS_DROPIN);
    for f in stale {
        if let Some(saved) = st.defs.get(&f) {
            restore_defs(ctx, &f, saved)?;
        }
        st.defs.remove(&f);
    }
    if file != Some(LOGIN_DEFS_DROPIN) && !dropin_restored {
        unrecorded_dropin(ctx)?;
    }
    let wanted = [("PASS_MAX_DAYS", p.max_age), ("PASS_MIN_DAYS", p.min_age.filter(|_| min_kept))];
    let Some(file) = file else {
        for (key, v) in wanted {
            if v.is_some() {
                let setting = if key == "PASS_MAX_DAYS" { "MaximumPasswordAge" } else { "MinimumPasswordAge" };
                note(notes, setting, ItemOutcome::Skipped, format!("neither {LOGIN_DEFS} nor {LOGIN_DEFS_DIR} exists"));
            }
        }
        return Ok(());
    };
    let original = ctx.sys.read_string_opt(file)?.unwrap_or_default();
    let mut text = original.clone();
    if file == LOGIN_DEFS_DROPIN && text.is_empty() {
        text = DROPIN_HEADER.into();
    }
    let saved = st.defs.entry(file.to_owned()).or_default();
    for (key, v) in wanted {
        match v {
            Some(v) => {
                let current = defs_line(&text, key);
                if current.as_ref().map(|(_, c)| c.as_str()) == Some(v.to_string().as_str()) {
                    continue;
                }
                let before = current.map(|(i, _)| text.lines().nth(i).unwrap_or_default().to_owned());
                saved.entry(key.to_owned()).or_insert(before);
                text = set_defs_line(&text, key, Some(&format!("{key}\t{v}")));
            }
            None => {
                if let Some(before) = saved.remove(key) {
                    text = set_defs_line(&text, key, before.as_deref());
                }
            }
        }
    }
    if saved.is_empty() {
        st.defs.remove(file);
    }
    write_defs(ctx, file, &original, &text)
}

/// Puts back the lines lgp set in `file`, one that is no longer in use. A file that
/// is gone stays gone: the administrator deleted it.
fn restore_defs(ctx: &mut CseCtx, file: &str, saved: &BTreeMap<String, Option<String>>) -> Result<()> {
    let Some(original) = ctx.sys.read_string_opt(file)? else { return Ok(()) };
    let mut text = original.clone();
    for (key, before) in saved {
        text = set_defs_line(&text, key, before.as_deref());
    }
    write_defs(ctx, file, &original, &text)
}

/// lgp's drop-in (its header says so) with no saved lines, while `/etc/login.defs` is
/// in use: the ages in it would override that file's. They are taken out; the file
/// goes only when nothing else is left, since the administrator may have added lines.
fn unrecorded_dropin(ctx: &mut CseCtx) -> Result<()> {
    let Some(original) = ctx.sys.read_string_opt(LOGIN_DEFS_DROPIN)? else { return Ok(()) };
    if !original.starts_with(DROPIN_HEADER) {
        return Ok(());
    }
    let mut text = original.clone();
    for key in ["PASS_MAX_DAYS", "PASS_MIN_DAYS"] {
        while defs_line(&text, key).is_some() {
            text = set_defs_line(&text, key, None);
        }
    }
    if text != original && !sets_nothing(&text) {
        ctx.warnings.push(format!(
            "{LOGIN_DEFS_DROPIN} has settings lgp did not write: lgp took its password ages out, since {LOGIN_DEFS} is the file in use for them, and kept the rest"
        ));
    }
    write_defs(ctx, LOGIN_DEFS_DROPIN, &original, &text)
}

/// Whether a login.defs file sets no key (only comments and blank lines): lgp's
/// drop-in is deleted then.
fn sets_nothing(text: &str) -> bool {
    text.lines().all(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
}

/// Writes `text` to `file` when it differs from `original`; lgp's drop-in is deleted
/// instead when it sets nothing.
fn write_defs(ctx: &mut CseCtx, file: &str, original: &str, text: &str) -> Result<()> {
    if file == LOGIN_DEFS_DROPIN && sets_nothing(text) {
        if !original.is_empty() {
            ctx.sys.remove_file(file)?;
            ctx.changes.push(format!("removed {file}"));
        }
    } else if text != original {
        let mode = std::fs::metadata(ctx.sys.path(file)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
        ctx.sys.write_file(file, text.as_bytes(), mode)?;
        ctx.changes.push(format!("edited {file} (PASS_MAX_DAYS, PASS_MIN_DAYS)"));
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

/// Whether an account's password never expires: no maximum (empty, -1) or 99999
/// and more, the Linux counterpart of Windows' "Password never expires".
pub fn never_expires(max: &str) -> bool {
    !matches!(max.trim().parse::<i64>(), Ok(v) if (0..NEVER).contains(&v))
}

/// Whether a maximum age of `max` days expires the password within `warn` days
/// (`PASS_WARN_AGE`), or has already.
pub fn expires_within(last_change: Option<i64>, max: i64, warn: i64, today: i64) -> bool {
    // A last change of 0 means "must change at next logon" already.
    max < NEVER && last_change.is_some_and(|d| d > 0 && today - d >= max - warn)
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64 / 86400).unwrap_or(0)
}

/// The Linux policy that lets the password ages reach existing local accounts.
pub const EXISTING_ACCOUNTS_POLICY: &str = "PasswordAgeExistingAccounts";

/// `chage -m`/`-M` for existing local accounts, only with the Linux policy
/// [`EXISTING_ACCOUNTS_POLICY`] enabled: accounts with a uid from UID_MIN to UID_MAX
/// (never root or a system account) and a password. The maximum skips accounts whose
/// password never expires, and those it would expire within PASS_WARN_AGE days. Each
/// account's previous values are recorded and put back when the setting goes. Where
/// the system keeps no minimum age (`min_kept` false) the minimum is skipped and a
/// recorded one is forgotten.
fn aging(ctx: &mut CseCtx, p: &Policy, st: &mut SecState, notes: &mut Notes, min_kept: bool, has_defs: bool) -> Result<()> {
    let existing = ctx.settings.policy(EXISTING_ACCOUNTS_POLICY).enabled();
    let (want_min, want_max) = if existing { (p.min_age.filter(|_| min_kept), p.max_age) } else { (None, None) };
    let new_only = "existing local accounts are unchanged (the Linux policy \"Apply password age policy to existing local accounts\" changes them)";
    // Without a login.defs file, login_defs has noted the ages as skipped.
    if let Some(m) = p.max_age.filter(|_| has_defs) {
        note(notes, "MaximumPasswordAge", ItemOutcome::Applied, format!("{}: PASS_MAX_DAYS {m} for new accounts; {new_only}", days(m)));
    }
    if let Some(m) = p.min_age.filter(|_| has_defs || !min_kept) {
        if min_kept {
            note(notes, "MinimumPasswordAge", ItemOutcome::Applied, format!("{m} days: PASS_MIN_DAYS {m} for new accounts; {new_only}"));
        } else {
            note(
                notes,
                "MinimumPasswordAge",
                ItemOutcome::Skipped,
                format!("{m} days: this system keeps no minimum password age (its chage has no -m, as in shadow-utils 4.20)"),
            );
        }
    }
    if want_max.is_none() && want_min.is_none() && st.aging.is_empty() {
        return Ok(());
    }
    let defs = login_defs_text(ctx.sys);
    let (uid_min, uid_max) = (defs_number(&defs, "UID_MIN", 1000).max(1), defs_number(&defs, "UID_MAX", 60000));
    let warn = defs_number(&defs, "PASS_WARN_AGE", 7).max(0);
    let passwd = ctx.sys.read_string_opt("/etc/passwd")?.unwrap_or_default();
    let shadow = ctx.sys.read_string_opt("/etc/shadow")?.unwrap_or_default();
    let accounts = local_accounts(&passwd, &shadow);
    let covered = |a: &Account| a.has_password && a.uid != 0 && a.name != "root" && i64::from(a.uid) >= uid_min && i64::from(a.uid) <= uid_max;
    let today = today();
    let have_chage = ctx.sys.have("chage");
    let (mut changed, mut never, mut too_old, mut kept, mut failed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());

    let mut names: Vec<String> = accounts.iter().filter(|a| covered(a)).map(|a| a.name.clone()).collect();
    names.extend(st.aging.keys().filter(|n| !names.contains(n)).cloned().collect::<Vec<_>>());
    for name in names {
        let Some(a) = accounts.iter().find(|a| a.name == name) else {
            // The account is gone: nothing to put back.
            st.aging.remove(&name);
            continue;
        };
        let (want_min, want_max) = if covered(a) { (want_min, want_max) } else { (None, None) };
        let mut rec = st.aging.get(&name).cloned().unwrap_or_default();
        let mut args: Vec<String> = Vec::new();
        match want_min {
            Some(m) if a.min != m.to_string() => {
                rec.min.get_or_insert(a.min.clone());
                args.extend(["-m".into(), m.to_string()]);
            }
            Some(_) => {}
            None => {
                // Without a minimum age on this system there is nothing to put back.
                if let Some(before) = rec.min.take().filter(|b| min_kept && *b != a.min) {
                    args.extend(["-m".into(), if before.is_empty() { "-1".into() } else { before }]);
                }
            }
        }
        match want_max {
            Some(m) if a.max != m.to_string() => {
                if rec.max.is_none() && never_expires(&a.max) {
                    // "Password never expires": left alone, as Windows does.
                    if m < NEVER {
                        never.push(name.clone());
                    }
                } else if expires_within(a.last_change, m, warn, today) {
                    too_old.push(name.clone());
                } else {
                    rec.max.get_or_insert(a.max.clone());
                    args.extend(["-M".into(), m.to_string()]);
                }
            }
            Some(_) => {}
            None => {
                if let Some(before) = rec.max.take().filter(|b| *b != a.max) {
                    let before_days = if never_expires(&before) { NEVER } else { before.trim().parse().unwrap_or(NEVER) };
                    if expires_within(a.last_change, before_days, warn, today) {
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
        ctx.warnings.push(format!(
            "left the maximum password age of {} as it is: putting the old value back would expire the password within {warn} days",
            kept.join(", ")
        ));
    }
    if let Some(m) = want_max {
        let mut d = format!("{}: PASS_MAX_DAYS {m}, chage -M {m} for existing local accounts with a password", days(m));
        if !never.is_empty() {
            d.push_str(&format!("; {} left alone: their password never expires", never.len()));
        }
        if !too_old.is_empty() {
            let w = format!(
                "{} left alone: the new maximum would expire their password within {warn} days; it applies once they change \
                 their password (or run `chage -M {m} <user>`)",
                too_old.join(", ")
            );
            d.push_str(&format!("; {w}"));
            ctx.warnings.push(format!("Maximum password age: {w}"));
        }
        note(notes, "MaximumPasswordAge", ItemOutcome::Applied, d);
    }
    if let Some(m) = want_min {
        note(
            notes,
            "MinimumPasswordAge",
            ItemOutcome::Applied,
            format!("{m} days: PASS_MIN_DAYS {m}, chage -m {m} for existing local accounts with a password"),
        );
    }
    if !failed.is_empty() {
        anyhow::bail!("{}", failed.join("; "));
    }
    Ok(())
}

// ----------------------------------------------------------------------- PAM

/// `/etc/security/faillock.conf` for the lockout policy. Never `even_deny_root`, so
/// root, and the members of `admin_group` when it is set, are never locked.
pub fn faillock_conf(l: &Lockout, admin_group: Option<&str>) -> String {
    let mut s = header("#", "account lockout for local accounts (Security Settings > Account Policies)");
    s.push_str(&format!("deny = {}\n", l.deny));
    if let Some(i) = l.fail_interval {
        s.push_str(&format!("fail_interval = {i}\n"));
    }
    if let Some(u) = l.unlock_time {
        s.push_str(&format!("unlock_time = {u}\n"));
    }
    s.push_str("# Domain (SSSD) users follow the domain's lockout policy on the domain controllers.\nlocal_users_only\n");
    if let Some(g) = admin_group {
        s.push_str(&format!(
            "# The local administrators are treated like root, which is never locked (\"Allow Administrator account lockout\" is not enabled).\nadmin_group = {g}\n"
        ));
    }
    s
}

/// The local administrators' group, as Local Users and Groups and Restricted Groups
/// see it (`sudo` or `wheel`, whichever exists), or the family's default.
fn admins(ctx: &CseCtx) -> String {
    crate::cse::gpp::local_users_groups::admin_group(ctx.sys, ctx.distro)
        .unwrap_or_else(|| if ctx.distro.family == Family::RedHat { "wheel" } else { "sudo" }.to_owned())
}

/// The local administrators' group pam_faillock leaves alone, unless the GPO allows
/// Administrator lockout.
fn admin_group(ctx: &CseCtx, p: &Policy) -> Option<String> {
    if p.admin_lockout {
        return None;
    }
    Some(admins(ctx))
}

/// `/etc/security/pwhistory.conf` for the password history policy (RedHat family,
/// where authselect's line takes no `remember`).
pub fn pwhistory_conf(remember: i64) -> String {
    format!("{}remember = {remember}\n", header("#", "password history (Security Settings > Account Policies)"))
}

fn lockout_note(notes: &mut Notes, p: &Policy, admins: &str, admin_group: Option<&str>) {
    let Some(l) = &p.lockout else {
        for k in ["ResetLockoutCount", "LockoutDuration", "AllowAdministratorLockout"] {
            note(notes, k, ItemOutcome::Skipped, "applies only with an account lockout threshold".into());
        }
        return;
    };
    let who = match admin_group {
        Some(g) => format!("local accounts; never root or members of {g}"),
        None => "local accounts, administrators too; never root".into(),
    };
    note(notes, "LockoutBadCount", ItemOutcome::Applied, format!("{}: pam_faillock deny = {} ({who})", l.deny, l.deny));
    let (v, d) = if p.admin_lockout {
        ("1", format!("members of {admins} can be locked out (root never is)"))
    } else {
        ("0", format!("members of {admins} are never locked out: admin_group = {admins}"))
    };
    note(notes, "AllowAdministratorLockout", ItemOutcome::Applied, format!("{v}: {d}"));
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
        for k in ["LockoutBadCount", "ResetLockoutCount", "LockoutDuration", "AllowAdministratorLockout"] {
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
    let admins = admins(ctx);
    lockout_note(notes, p, &admins, admin_group(ctx, p).as_deref());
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
            // Files from an earlier refresh (pam-auth-update has gone since): a stack
            // that still names lgp's profiles keeps their values rather than
            // pam_faillock's defaults, until lgp can take them out.
            let owned = ctx.state.owned_by(ID);
            if !owned.is_empty() {
                let mut keep = Vec::new();
                for path in &owned {
                    if let Some(text) = ctx.sys.read_opt(path)? {
                        keep.push(DesiredFile::new(path.clone(), text, 0o644));
                    }
                }
                ctx.warnings.push(format!(
                    "lgp cannot take its account policy lines out of PAM here (pam-auth-update or authselect is missing), so {} stay until it can",
                    owned.join(", ")
                ));
                ctx.sync_files(&keep)?;
            }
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
        for (name, text) in [units::DEBIAN_FAILLOCK_PROFILE, units::DEBIAN_FAILLOCK_AUTHFAIL_PROFILE, units::DEBIAN_FAILLOCK_AUTHSUCC_PROFILE] {
            profiles.push((name.to_owned(), text.to_owned()));
        }
        desired.push(DesiredFile::new(FAILLOCK_CONF, faillock_conf(l, admin_group(ctx, p).as_deref()), 0o644));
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

/// Whether pam_pwhistory reads [`PWHISTORY_CONF`] (pam 1.5.0 upstream; RHEL 9.2's
/// 1.5.1-13). True when the module cannot be found to tell.
fn pwhistory_reads_conf(sys: &Sys) -> bool {
    for dir in ["/usr/lib64/security", "/lib64/security", "/usr/lib/security", "/usr/lib/x86_64-linux-gnu/security"] {
        if let Ok(Some(module)) = sys.read_opt(format!("{dir}/pam_pwhistory.so")) {
            return module.windows(PWHISTORY_CONF.len()).any(|w| w == PWHISTORY_CONF.as_bytes());
        }
    }
    true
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
        if feature == "with-pwhistory" && !pwhistory_reads_conf(ctx.sys) {
            // authselect's line has no `remember`: without the file pam_pwhistory would
            // keep its default (10) whatever the policy says.
            pam_not_applied(notes, p, false, true, "this pam_pwhistory does not read /etc/security/pwhistory.conf (pam before 1.5.1-13, RHEL 9.2)");
        } else if available.contains(&feature) {
            wanted.push(feature);
        } else {
            pam_not_applied(notes, p, lockout, !lockout, &format!("lgp's authselect profile has no {feature} feature (authselect too old)"));
        }
    }
    // authselect's pam_faillock lines guarded before the feature can be on. Lines
    // someone else put in the profile are not lgp's to change; with one there, the
    // feature stays off (or goes off below).
    if wanted.contains(&"with-faillock") {
        let unmanaged = if ctx.sys.dry_run { Vec::new() } else { pam_setup::unmanaged_faillock_lines(ctx.sys)? };
        if unmanaged.is_empty() {
            let edited = pam_setup::guard_authselect_profile(ctx.sys)?;
            if !edited.is_empty() {
                ctx.sys.exec_ok(Cmd::new("authselect").arg("apply-changes"))?;
                ctx.changes.push(format!("guarded the pam_faillock lines of {}", edited.join(", ")));
            }
        } else {
            let why = format!(
                "lgp's authselect profile has pam_faillock lines not managed by lgp, which it leaves as they are, so it does not enable with-faillock: {}",
                unmanaged.join("; ")
            );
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
    // authselect's own pam_faillock lines back, once lgp no longer wants the feature.
    if !wanted.contains(&"with-faillock") && !held.iter().any(|f| f == "with-faillock") {
        let edited = pam_setup::unguard_authselect_profile(ctx.sys)?;
        if !edited.is_empty() {
            ctx.sys.exec_ok(Cmd::new("authselect").arg("apply-changes"))?;
            ctx.changes.push(format!("put authselect's pam_faillock lines back in {}", edited.join(", ")));
        }
    }
    if let Some(l) = &p.lockout {
        if wanted.contains(&"with-faillock") {
            desired.push(DesiredFile::new(FAILLOCK_CONF, faillock_conf(l, admin_group(ctx, p).as_deref()), 0o644));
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
