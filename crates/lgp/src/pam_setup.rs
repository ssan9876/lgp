//! PAM and NSS changes made by `lgp join`, and their undoing by `lgp leave`.
//!
//! A mistake here can lock every user out of the machine, so the rules are:
//! leave removes only what join added (the SSSD packages edit PAM and NSS
//! themselves when they are installed, before join can take a backup), and a
//! step that fails is reported, never skipped silently.

use crate::distro::{Distro, Family};
use crate::sys::{Cmd, Sys};
use crate::units;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub(crate) mod stack;
pub use stack::{Edited, Outcome};

/// nsswitch.conf databases that join or the SSSD packages may add `sss` to.
const SSS_DATABASES: &[&str] = &["passwd", "group", "shadow", "services", "netgroup", "sudoers", "automount"];

/// What join turns on in the common-* files (pam-auth-update profiles on Debian,
/// pam-config options on SUSE), with the file and module that show it is on.
const DEBIAN_PROFILES: &[(&str, &str, &str)] =
    &[("sss", "/etc/pam.d/common-auth", "pam_sss.so"), ("mkhomedir", "/etc/pam.d/common-session", "pam_mkhomedir.so")];

/// SUSE ships nsswitch.conf here (Tumbleweed, Leap 16); /etc/nsswitch.conf, when
/// there is one, is used instead.
#[cfg(test)]
const VENDOR_NSSWITCH: &str = "/usr/etc/nsswitch.conf";

/// nsswitch.conf as glibc reads it: /etc's, else SUSE's vendor file.
pub fn nsswitch_text(sys: &Sys) -> Result<Option<String>> {
    Ok(sys.read_etc_or_vendor("/etc/nsswitch.conf")?.map(|(_, text)| text))
}

const AUTHSELECT_PROFILE_DIR: &str = "/etc/authselect/custom/lgp";

/// What NSS and PAM looked like before join installed anything.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Before {
    /// nsswitch.conf databases that already listed `sss`.
    pub nsswitch_sss: Vec<String>,
    /// What of [`DEBIAN_PROFILES`] was already on: pam-auth-update profiles
    /// (Debian), pam-config options (SUSE).
    pub pam_profiles: Vec<String>,
}

fn active_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with('#'))
}

/// Call before installing packages: libnss-sss and libpam-sss enable
/// themselves on install.
pub fn record_before(sys: &Sys, family: Family) -> Result<Before> {
    let ns = nsswitch_text(sys)?.unwrap_or_default();
    let nsswitch_sss = active_lines(&ns)
        .filter_map(|l| l.split_once(':'))
        .filter(|(db, rest)| SSS_DATABASES.contains(&db.trim()) && rest.split_whitespace().any(|w| w == "sss"))
        .map(|(db, _)| db.trim().to_owned())
        .collect();
    let pam_profiles = if matches!(family, Family::Debian | Family::Suse) { profiles_on(sys)? } else { Vec::new() };
    Ok(Before { nsswitch_sss, pam_profiles })
}

/// What of [`DEBIAN_PROFILES`] is on in the common-* files now.
fn profiles_on(sys: &Sys) -> Result<Vec<String>> {
    let mut on = Vec::new();
    for (profile, file, module) in DEBIAN_PROFILES {
        let text = sys.read_string_opt(file)?.unwrap_or_default();
        if active_lines(&text).any(|l| l.contains(module)) {
            on.push((*profile).to_owned());
        }
    }
    Ok(on)
}

/// On authselect systems PAM and nsswitch.conf belong to the selected profile
/// (nsswitch.conf is a symlink into it): edit them only through authselect.
pub fn uses_authselect(sys: &Sys, distro: &Distro) -> bool {
    distro.family == Family::RedHat && sys.have("authselect")
}

/// Adds `sss` to the passwd/group/shadow lines of nsswitch.conf if missing.
pub fn nsswitch_with_sss(text: &str) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            let key = l.split(':').next().unwrap_or("").trim();
            if ["passwd", "group", "shadow"].contains(&key) && !l.trim_start().starts_with('#') && !l.split_whitespace().any(|w| w == "sss") {
                changed = true;
                format!("{} sss", l.trim_end())
            } else {
                l.to_owned()
            }
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

/// Removes `sss` (and an action like `[NOTFOUND=return]` right after it) from
/// every database line except those in `keep`.
pub fn nsswitch_without_sss(text: &str, keep: &[String]) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            let Some((key, rest)) = l.split_once(':') else { return l.to_owned() };
            let db = key.trim();
            if l.trim_start().starts_with('#') || !SSS_DATABASES.contains(&db) || keep.iter().any(|k| k == db) || !rest.split_whitespace().any(|w| w == "sss") {
                return l.to_owned();
            }
            changed = true;
            let mut words = Vec::new();
            let mut it = rest.split_whitespace().peekable();
            while let Some(w) = it.next() {
                if w == "sss" {
                    let _ = it.next_if(|n| n.starts_with('['));
                } else {
                    words.push(w);
                }
            }
            if words.is_empty() {
                words.push("files");
            }
            let pad = &rest[..rest.len() - rest.trim_start().len()];
            format!("{key}:{pad}{}", words.join(" "))
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

/// Appends lgp's session lines (pam_env for the Environment policy, then the
/// `lgp pam` hook) to an authselect profile file that lacks them; they land in
/// the session section, which comes last. None if nothing is missing or the
/// file is empty (not a profile file).
pub fn with_lgp_session_lines(text: &str) -> Option<String> {
    let has = |line: &str| text.lines().any(|l| l.split_whitespace().eq(line.split_whitespace()));
    let missing: Vec<&str> = [units::PAM_ENV_LINE, units::PAM_LINE].into_iter().filter(|l| !has(l)).collect();
    (!missing.is_empty() && !text.trim().is_empty()).then(|| format!("{}\n{}\n", text.trim_end(), missing.join("\n")))
}

/// The files of an authselect profile that may hold pam_faillock lines.
const AUTHSELECT_PAM_FILES: [&str; 5] = ["system-auth", "password-auth", "smartcard-auth", "fingerprint-auth", "postlogin"];

/// The template authselect's pam_faillock lines carry.
const WITH_FAILLOCK: &str = "{include if \"with-faillock\"}";

/// The pam_faillock lines of authselect's sssd profile (`with-faillock`), word for
/// word, and the guarded line lgp puts in place of each while it has the feature on:
/// `preauth` with [`units::FAILLOCK_PREAUTH_CONTROL`], `authfail` and the account
/// line `optional` (authselect has them `required`, so a missing module would refuse
/// every logon; `authfail` is followed by `required pam_deny` anyway), and
/// [`units::FAILLOCK_ARGS`]. The account line stays, as authselect has it: it clears
/// a local user's failures at every account check, cron's included.
fn authselect_faillock_lines() -> [(&'static str, String); 3] {
    let args = units::FAILLOCK_ARGS;
    [
        ("auth required pam_faillock.so preauth silent", format!("auth {} pam_faillock.so preauth silent {args}", units::FAILLOCK_PREAUTH_CONTROL)),
        ("auth required pam_faillock.so authfail", format!("auth optional pam_faillock.so authfail {args}")),
        ("account required pam_faillock.so", format!("account optional pam_faillock.so {args}")),
    ]
}

/// An active profile line as its words and its template part (`{...}`).
fn line_parts(line: &str) -> Option<(Vec<&str>, String)> {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    // The template starts at the first `{` outside a control's brackets.
    let control_end = if let Some(rest) = t.split_once(char::is_whitespace).map(|(_, r)| r.trim_start()) {
        if rest.starts_with('[') {
            t.len() - rest.len() + rest.find(']').unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };
    let (body, template) = match t[control_end..].find('{') {
        Some(i) => (&t[..control_end + i], t[control_end + i..].split_whitespace().collect::<Vec<_>>().join(" ")),
        None => (t, String::new()),
    };
    Some((body.split_whitespace().collect(), template))
}

/// A profile line laid out as authselect lays them out (type, control, module and
/// arguments, template in columns 1, 13, 58 and 113).
fn profile_line(words: &str, template: &str) -> String {
    let (ty, rest) = words.split_once(' ').unwrap_or((words, ""));
    let (control, rest) = if rest.starts_with('[') { rest.split_at(rest.find(']').map_or(0, |i| i + 1)) } else { rest.split_once(' ').unwrap_or((rest, "")) };
    let line = format!("{ty:<12}{control:<45}{}", rest.trim());
    if template.is_empty() {
        line
    } else {
        format!("{line:<111} {template}")
    }
}

/// `line` swapped (authselect's line to lgp's guarded one, or back), when it is one of
/// [`authselect_faillock_lines`] with authselect's template; None for every other line.
fn swap_faillock_line(line: &str, to_guarded: bool) -> Option<String> {
    let (words, template) = line_parts(line)?;
    if template != WITH_FAILLOCK {
        return None;
    }
    authselect_faillock_lines().into_iter().find_map(|(stock, guarded)| {
        let (from, to) = if to_guarded { (stock.to_owned(), guarded) } else { (guarded, stock.to_owned()) };
        from.split_whitespace().eq(words.iter().copied()).then(|| profile_line(&to, &template))
    })
}

/// authselect's own pam_faillock line, guarded (see [`authselect_faillock_lines`]);
/// None for every other line, which lgp leaves as it is.
#[cfg(test)]
fn guarded_faillock_line(line: &str) -> Option<String> {
    swap_faillock_line(line, true)
}

fn swap_faillock_lines(text: &str, to_guarded: bool) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| match swap_faillock_line(l, to_guarded) {
            Some(g) => {
                changed = true;
                g
            }
            None => l.to_owned(),
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

/// `text` with authselect's pam_faillock lines guarded; None if it has none.
#[cfg(test)]
fn guarded_faillock_lines(text: &str) -> Option<String> {
    swap_faillock_lines(text, true)
}

/// `text` with lgp's guarded pam_faillock lines back as authselect wrote them; None if it has none.
#[cfg(test)]
fn stock_faillock_lines(text: &str) -> Option<String> {
    swap_faillock_lines(text, false)
}

fn swap_authselect_profile(sys: &Sys, to_guarded: bool) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    if sys.dry_run {
        return Ok(changed);
    }
    for f in AUTHSELECT_PAM_FILES {
        let p = format!("{AUTHSELECT_PROFILE_DIR}/{f}");
        let Some(text) = sys.read_string_opt(&p)? else { continue };
        if let Some(new) = swap_faillock_lines(&text, to_guarded) {
            sys.write_file(&p, new.as_bytes(), 0o644)?;
            changed.push(p);
        }
    }
    Ok(changed)
}

/// Guards authselect's pam_faillock lines in lgp's own authselect profile, for the
/// Security Settings extension, before it enables `with-faillock`. Only those exact
/// lines: any other pam_faillock line is the administrator's and stays as it is
/// (see [`unmanaged_faillock_lines`]). Returns the files changed; `authselect
/// apply-changes` brings them to /etc/pam.d.
pub fn guard_authselect_profile(sys: &Sys) -> Result<Vec<String>> {
    swap_authselect_profile(sys, true)
}

/// Undoes [`guard_authselect_profile`], once lgp no longer wants `with-faillock`.
pub fn unguard_authselect_profile(sys: &Sys) -> Result<Vec<String>> {
    swap_authselect_profile(sys, false)
}

/// The auth and account pam_faillock lines of lgp's authselect profile that are
/// neither authselect's nor lgp's guarded ones (`<file>: <line>`): not managed by
/// lgp, so left as they are, and lgp does not enable `with-faillock` while there is one.
pub fn unmanaged_faillock_lines(sys: &Sys) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for f in AUTHSELECT_PAM_FILES {
        let Some(text) = sys.read_string_opt(format!("{AUTHSELECT_PROFILE_DIR}/{f}"))? else { continue };
        for l in active_lines(&text).filter(|l| l.contains("pam_faillock.so")) {
            let ty = l.split_whitespace().next().unwrap_or_default().trim_start_matches('-');
            if matches!(ty, "auth" | "account") && swap_faillock_line(l, true).is_none() && swap_faillock_line(l, false).is_none() {
                out.push(format!("{f}: {}", l.trim()));
            }
        }
    }
    Ok(out)
}

/// The selected authselect profile and its features (`authselect current --raw`),
/// None when authselect has none selected or cannot tell.
pub fn authselect_current(sys: &Sys) -> Result<Option<Vec<String>>> {
    let out = sys.query(Cmd::new("authselect").args(["current", "--raw"]))?;
    let words: Vec<String> = out.stdout.split_whitespace().map(str::to_owned).collect();
    Ok((out.ok() && !words.is_empty()).then_some(words))
}

/// lgp's own authselect profile, as `authselect current` names it.
pub const LGP_AUTHSELECT_PROFILE: &str = "custom/lgp";

/// How much of a pam-auth-update profile is in /etc/pam.d.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// Every section's lines are there.
    Active,
    /// Some lines are there, not all.
    Partial,
    Absent,
}

/// The lines of a pam-auth-update profile by section (`Auth`, `Auth-Initial`,
/// `Account`, ...), each line as its words.
fn profile_sections(profile: &str) -> Vec<(String, Vec<Vec<String>>)> {
    let mut out: Vec<(String, Vec<Vec<String>>)> = Vec::new();
    for l in profile.lines() {
        if l.starts_with([' ', '\t']) {
            if let Some((_, lines)) = out.last_mut() {
                if !l.trim().is_empty() {
                    lines.push(l.split_whitespace().map(str::to_owned).collect());
                }
            }
        } else if let Some((key, _)) = l.split_once(':') {
            out.push((key.trim().to_owned(), Vec::new()));
        }
    }
    out
}

/// Whether the lines of `profile` are in the common-* files pam-auth-update
/// writes (`files` gives each file's text by name, `common-auth`, ...). A section
/// counts when all its lines are there, or all its `-Initial` lines.
pub fn profile_presence(profile: &str, files: &dyn Fn(&str) -> String) -> Presence {
    let sections = profile_sections(profile);
    let (mut complete, mut any, mut total) = (0, false, 0);
    for (kind, file) in [("Auth", "common-auth"), ("Account", "common-account"), ("Password", "common-password"), ("Session", "common-session")] {
        let lines_of = |name: &str| sections.iter().filter(|(k, _)| k == name).flat_map(|(_, l)| l.clone()).collect::<Vec<_>>();
        let (plain, initial) = (lines_of(kind), lines_of(&format!("{kind}-Initial")));
        if plain.is_empty() && initial.is_empty() {
            continue;
        }
        total += 1;
        let text = files(file);
        let ty = kind.to_ascii_lowercase();
        let have: Vec<Vec<&str>> = active_lines(&text)
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .filter(|w| w.first() == Some(&ty.as_str()))
            .map(|w| w[1..].to_vec())
            .collect();
        let present = |line: &Vec<String>| have.iter().any(|h| h.iter().eq(line.iter()));
        let all = |lines: &[Vec<String>]| !lines.is_empty() && lines.iter().all(present);
        if all(&plain) || all(&initial) {
            complete += 1;
        }
        any |= plain.iter().chain(&initial).any(present);
    }
    match (complete, any) {
        (c, _) if c == total && total > 0 => Presence::Active,
        (_, true) => Presence::Partial,
        _ => Presence::Absent,
    }
}

/// [`profile_presence`] on this system's /etc/pam.d.
pub fn debian_profile_presence(sys: &Sys, profile: &str) -> Result<Presence> {
    let mut texts = std::collections::BTreeMap::new();
    for f in ["common-auth", "common-account", "common-password", "common-session"] {
        texts.insert(f, sys.read_string_opt(format!("/etc/pam.d/{f}"))?.unwrap_or_default());
    }
    Ok(profile_presence(profile, &|f| texts.get(f).cloned().unwrap_or_default()))
}

/// The authselect profile before join as join records it (`authselect current
/// --raw`, trimmed): lgp's own profile, with any features, is never the
/// computer's (only an earlier, failed attempt selected it), so it is recorded as
/// not known (empty), as when authselect had none selected.
fn profile_before_join(raw: &str) -> &str {
    let raw = raw.trim();
    if raw.split_whitespace().next() == Some(LGP_AUTHSELECT_PROFILE) {
        ""
    } else {
        raw
    }
}

/// Enables SSSD, home directory creation and the lgp session hook in PAM, the
/// way each distribution expects. Returns how it was done, for [`restore`]. On
/// SUSE and Arch lgp's own lines come after, from [`edit_stack`], once join has
/// recorded what it edits. `recorded` is how an earlier, failed attempt's record
/// says it was done (empty when there is none): on authselect systems its profile
/// is the computer's when `authselect current` names lgp's own, which that
/// attempt selected; any other current profile the admin selected since, and it
/// is the computer's (#148). `record` gets the result before authselect changes
/// anything, for a failed attempt's record to hold it.
pub fn configure(sys: &Sys, distro: &Distro, recorded: &str, record: &mut dyn FnMut(&str) -> Result<()>) -> Result<String> {
    match distro.family {
        Family::Debian => {
            let _ = sys.exec(Cmd::new("pam-auth-update").args(["--enable", "sss", "mkhomedir", "lgp"]));
            Ok("debian".into())
        }
        Family::RedHat if uses_authselect(sys, distro) => {
            let current = authselect_current(sys)?.unwrap_or_default().join(" ");
            let previous = match recorded.strip_prefix("authselect:") {
                Some(recorded) if profile_before_join(&current).is_empty() => recorded.to_owned(),
                _ => current,
            };
            let how = format!("authselect:{}", profile_before_join(&previous));
            record(&how)?;
            let _ = sys.exec(Cmd::new("authselect").args(["create-profile", "lgp", "-b", "sssd", "--symlink-meta", "--symlink-nsswitch", "--symlink-dconf"]));
            if !sys.dry_run {
                for f in ["system-auth", "password-auth"] {
                    let p = format!("{AUTHSELECT_PROFILE_DIR}/{f}");
                    let text = sys.read_string_opt(&p)?.unwrap_or_default();
                    if let Some(new) = with_lgp_session_lines(&text) {
                        sys.write_file(&p, new.as_bytes(), 0o644)?;
                    }
                }
            }
            sys.exec_ok(Cmd::new("authselect").args(["select", "custom/lgp", "with-mkhomedir", "--force"]))?;
            let _ = sys.exec(crate::sys::systemctl(["enable", "--now", "oddjobd"]));
            Ok(how)
        }
        // lgp's session lines: edit_stack, after join has recorded what it edits.
        Family::Suse => {
            // As authselect's: SSSD logons without SSSD in PAM are a failed join. pam-config
            // fails when the admin made a common-* file their own (no link to the -pc file).
            if sys.have("pam-config") {
                sys.exec_ok(Cmd::new("pam-config").args(["-a", "--sss", "--mkhomedir"]))
                    .context("pam-config could not add SSSD to PAM (its own message above says why); fix it and run lgp join again")?;
            }
            Ok("suse".into())
        }
        Family::Arch => Ok("arch".into()),
        _ => Ok("manual".into()),
    }
}

/// Adds lgp's session lines on SUSE and Arch, where no tool does (and on Arch
/// SSSD's lines): see [`stack`]. `how` is what [`configure`] returned (any other
/// changes nothing); `recorded` is join's record of the files, empty at join.
/// `record` gets the files before the first write. Also run at the daemon's start,
/// to put back lines that went missing.
pub fn edit_stack(sys: &Sys, how: &str, recorded: &[Edited], record: &mut dyn FnMut(&[Edited]) -> Result<()>) -> Result<Outcome> {
    let family = match how {
        "suse" => Family::Suse,
        "arch" => Family::Arch,
        _ => return Ok(Outcome { edited: recorded.to_vec(), ..Default::default() }),
    };
    let mut out = stack::apply(sys, family, recorded, record)?;
    if family == Family::Suse && !sys.have("pam-config") {
        out.warnings.push("pam-config is not installed, so SSSD is not in PAM: add pam_sss and pam_mkhomedir to the common-* files yourself".into());
    }
    Ok(out)
}

/// Brings lgp's PAM lines installed by an earlier version's [`configure`] up to
/// this version (computers joined before the Environment policy have no
/// pam_env line). `how` is what [`configure`] returned. Returns what changed;
/// changes nothing when everything is current or PAM was set up by hand. The PAM
/// lines of the account policies are not join's: the Security Settings extension
/// writes them (Debian profiles, guarded authselect lines) at every refresh.
pub fn refresh(sys: &Sys, how: &str) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    if how == "debian" {
        // Only a profile join wrote: a missing one was removed on purpose.
        let current = sys.read_string_opt(units::DEBIAN_PAM_PROFILE_PATH)?;
        if current.is_some_and(|t| t != units::DEBIAN_PAM_PROFILE) {
            sys.write_file(units::DEBIAN_PAM_PROFILE_PATH, units::DEBIAN_PAM_PROFILE.as_bytes(), 0o644)?;
            // --package: what Debian maintainer scripts run after changing a profile.
            sys.exec_ok(Cmd::new("pam-auth-update").arg("--package").env("DEBIAN_FRONTEND", "noninteractive"))?;
            changed.push(format!("updated {} and ran pam-auth-update", units::DEBIAN_PAM_PROFILE_PATH));
        }
    } else if how.starts_with("authselect:") {
        let mut edited = false;
        for f in ["system-auth", "password-auth"] {
            let p = format!("{AUTHSELECT_PROFILE_DIR}/{f}");
            let text = sys.read_string_opt(&p)?.unwrap_or_default();
            if let Some(new) = with_lgp_session_lines(&text) {
                sys.write_file(&p, new.as_bytes(), 0o644)?;
                changed.push(format!("added lgp's session lines to {p}"));
                edited = true;
            }
        }
        // The pam_faillock lines are not join's: the Security Settings extension
        // guards them only while it has `with-faillock` on.
        // The edited profile reaches /etc/pam.d only when it is the selected one.
        let current = sys.query(Cmd::new("authselect").args(["current", "--raw"]))?;
        if edited && current.ok() && current.stdout.split_whitespace().next() == Some("custom/lgp") {
            sys.exec_ok(Cmd::new("authselect").arg("apply-changes"))?;
            changed.push("ran authselect apply-changes".into());
        }
    }
    Ok(changed)
}

/// What of [`DEBIAN_PROFILES`] join turned on: what was off before it.
fn added_profiles(before: Option<&Before>) -> Vec<&'static str> {
    match before {
        Some(b) => DEBIAN_PROFILES.iter().map(|p| p.0).filter(|p| !b.pam_profiles.iter().any(|x| x == p)).collect(),
        None => Vec::new(),
    }
}

/// After a join attempt that failed before [`configure`] (no `how` recorded), on
/// Debian and Ubuntu: the `sss` profile, when it is on now and `before` says it
/// was not, is turned off again: libpam-sss turned it on when it was installed
/// (lgp's .deb included). No package and no such attempt turns `mkhomedir` on, so
/// an admin's `mkhomedir` stays.
pub fn disable_package_profiles(sys: &Sys, family: Family, before: Option<&Before>, warnings: &mut Vec<String>) {
    if family != Family::Debian {
        return;
    }
    let on = match profiles_on(sys) {
        Ok(on) => on,
        Err(e) => {
            warnings.push(format!("PAM was not restored: {e:#}"));
            return;
        }
    };
    let added: Vec<&str> = added_profiles(before).into_iter().filter(|p| *p == "sss" && on.iter().any(|o| o == p)).collect();
    if added.is_empty() {
        return;
    }
    let cmd = Cmd::new("pam-auth-update").arg("--disable").args(added);
    let shown = cmd.display();
    match sys.exec(cmd.env("DEBIAN_FRONTEND", "noninteractive")) {
        Ok(out) if out.ok() => {}
        Ok(out) => warnings.push(format!("`{shown}` failed, so PAM may still use SSSD: {}", out.error_text())),
        Err(e) => warnings.push(format!("`{shown}` failed, so PAM may still use SSSD: {e:#}")),
    }
}

/// Undoes [`configure`] and [`edit_stack`] (`edited`, the files it changed).
/// `before` is None for joins recorded by lgp 0.1.0-alpha.1, which did not
/// record it; then only lgp's own hook goes.
pub fn restore(sys: &Sys, how: &str, before: Option<&Before>, edited: &[Edited], warnings: &mut Vec<String>) -> Result<()> {
    stack::restore(sys, edited, warnings);
    if how == "suse" {
        let added = added_profiles(before);
        if !added.is_empty() && sys.have("pam-config") {
            let cmd = Cmd::new("pam-config").arg("-d").args(added.iter().map(|p| format!("--{p}")));
            let shown = cmd.display();
            let out = sys.exec(cmd)?;
            if !out.ok() {
                warnings.push(format!("`{shown}` failed, so PAM may still use SSSD: {}", out.error_text()));
            }
        }
    } else if how == "debian" {
        // --disable (not --remove) for profiles whose packages stay installed:
        // a removed profile counts as unseen and is enabled again by the next
        // package upgrade.
        let added = added_profiles(before);
        let mut cmd = Cmd::new("pam-auth-update").args(["--remove", "lgp"]);
        if !added.is_empty() {
            cmd = cmd.arg("--disable").args(added);
        }
        let shown = cmd.display();
        let out = sys.exec(cmd.env("DEBIAN_FRONTEND", "noninteractive"))?;
        if !out.ok() {
            warnings.push(format!("`{shown}` failed, so PAM may still use SSSD: {}", out.error_text()));
        }
    } else if let Some(previous) = how.strip_prefix("authselect:") {
        restore_authselect(sys, previous, warnings)?;
    }
    Ok(())
}

/// Selects the profile that was in use before join, or a local-only one
/// when it is not known (none, or lgp's own) or gone, with a warning naming
/// it; then deletes lgp's custom profile.
fn restore_authselect(sys: &Sys, previous: &str, warnings: &mut Vec<String>) -> Result<()> {
    let list = sys.query(Cmd::new("authselect").arg("list"))?;
    let listed: Vec<&str> =
        if list.ok() { list.stdout.lines().filter_map(|l| l.trim().trim_start_matches('-').split_whitespace().next()).collect() } else { Vec::new() };
    let previous = profile_before_join(previous);
    let mut words: Vec<&str> = previous.split_whitespace().collect();
    let mut fallback = None;
    if !words.first().is_some_and(|p| listed.contains(p)) {
        // authselect 1.2 (RHEL 9) has no `local` profile; `minimal` is its local-users-only one.
        let local = if listed.contains(&"local") { "local" } else { "minimal" };
        let why = if previous.is_empty() {
            format!("the authselect profile in use before join is not known (none was selected, or only lgp's own {LGP_AUTHSELECT_PROFILE})")
        } else {
            format!("the authselect profile in use before join, `{previous}`, is no longer available")
        };
        fallback = Some(format!(
            "{why}, so leave selected `{local}` (local users only); to use another, run `authselect select <profile> --force` (`authselect list` lists them)"
        ));
        words = vec![local];
    }
    let out = sys.exec(Cmd::new("authselect").arg("select").args(words.iter().copied()).arg("--force"))?;
    warnings.extend(fallback.filter(|_| out.ok()));
    if !out.ok() {
        warnings.push(format!(
            "`authselect select {} --force` failed, so PAM and NSS still use SSSD through custom/lgp; select a local profile yourself (see `authselect list`): {}",
            words.join(" "),
            out.error_text()
        ));
        return Ok(());
    }
    if !sys.dry_run {
        match std::fs::remove_dir_all(sys.path(AUTHSELECT_PROFILE_DIR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => warnings.push(format!("cannot remove {AUTHSELECT_PROFILE_DIR}: {e}")),
            _ => {}
        }
    }
    Ok(())
}

/// Takes `sss` out of the nsswitch.conf lines it was not on before join.
/// A symlinked nsswitch.conf belongs to authselect and is left to it.
pub fn restore_nsswitch(sys: &Sys, before: Option<&Before>, warnings: &mut Vec<String>) -> Result<()> {
    let Some(before) = before else { return Ok(()) };
    let path = sys.path("/etc/nsswitch.conf");
    if std::fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
        return Ok(());
    }
    let text = sys.read_string_opt("/etc/nsswitch.conf")?.unwrap_or_default();
    if let Some(new) = nsswitch_without_sss(&text, &before.nsswitch_sss) {
        if let Err(e) = sys.write_file("/etc/nsswitch.conf", new.as_bytes(), 0o644) {
            warnings.push(format!("cannot remove sss from /etc/nsswitch.conf, so domain users may still resolve: {e:#}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing::{self, install};

    fn put(sys: &Sys, p: &str, content: &str) {
        let path = sys.path(p);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn nsswitch_editing() {
        let t = "# comment\npasswd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts: files dns\n";
        let n = nsswitch_with_sss(t).unwrap();
        assert!(n.contains("passwd:         files systemd sss\n"));
        assert!(n.contains("shadow:         files sss\n"));
        assert!(n.contains("hosts: files dns\n"));
        assert_eq!(nsswitch_with_sss(&n), None);

        let t = "# sss here stays\npasswd:   files systemd sss\ngroup:    files sss [NOTFOUND=return] systemd\nsudoers:  sss\nhosts:    files dns\nnetgroup: nis sss\n";
        let n = nsswitch_without_sss(t, &["netgroup".to_owned()]).unwrap();
        assert_eq!(n, "# sss here stays\npasswd:   files systemd\ngroup:    files systemd\nsudoers:  files\nhosts:    files dns\nnetgroup: nis sss\n");
        assert_eq!(nsswitch_without_sss(&n, &["netgroup".to_owned()]), None);
    }

    #[test]
    fn authselect_profile_gets_the_pam_env_and_lgp_session_lines() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "authselect");
        let rocky = Distro::from_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4");
        // What `authselect create-profile lgp -b sssd` leaves (RHEL 9, abridged).
        let system_auth = "auth        required                                     pam_env.so\n\
                           auth        sufficient                                   pam_unix.so {if not \"without-nullok\":nullok}\n\
                           session     optional                                     pam_keyinit.so revoke\n\
                           session     required                                     pam_unix.so\n\
                           session     optional                                     pam_sss.so\n";
        put(&sys, "/etc/authselect/custom/lgp/system-auth", system_auth);
        put(&sys, "/etc/authselect/custom/lgp/password-auth", system_auth);
        assert_eq!(configure(&sys, &rocky, "", &mut |_| Ok(())).unwrap(), "authselect:");
        assert!(fake.ran("authselect select custom/lgp with-mkhomedir --force"));
        for f in ["system-auth", "password-auth"] {
            let text = std::fs::read_to_string(sys.path(format!("/etc/authselect/custom/lgp/{f}"))).unwrap();
            assert!(text.starts_with(system_auth), "{f}: the profile's own lines changed");
            assert_eq!(&text[system_auth.len()..], format!("{}\n{}\n", units::PAM_ENV_LINE, units::PAM_LINE), "{f}");
            assert!(text.contains("session     optional      pam_env.so readenv=1 envfile=/etc/lgp/environment\n"));
            // Joining again adds nothing.
            assert_eq!(with_lgp_session_lines(&text), None);
        }
        // A profile from an older join that has only the lgp hook gets pam_env too.
        let old = format!("{system_auth}{}\n", units::PAM_LINE);
        assert_eq!(with_lgp_session_lines(&old), Some(format!("{old}{}\n", units::PAM_ENV_LINE)));
        assert_eq!(with_lgp_session_lines(""), None);
    }

    #[test]
    fn refresh_updates_an_older_debian_profile_once() {
        let (_d, sys, fake) = testing::sys();
        // Nothing written by join: nothing to refresh.
        assert!(refresh(&sys, "debian").unwrap().is_empty());
        // The alpha.2 profile: the lgp hook without pam_env.
        let old = "Name: Linux Group Policy (user policy, logon and logoff scripts)\nDefault: yes\nPriority: 0\nSession-Type: Additional\nSession:\n\toptional\t\t\tpam_exec.so quiet /usr/sbin/lgp pam\n";
        put(&sys, units::DEBIAN_PAM_PROFILE_PATH, old);
        let changed = refresh(&sys, "debian").unwrap();
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert_eq!(std::fs::read_to_string(sys.path(units::DEBIAN_PAM_PROFILE_PATH)).unwrap(), units::DEBIAN_PAM_PROFILE);
        assert_eq!(fake.commands(), ["pam-auth-update --package"]);
        // Current: nothing runs again.
        assert!(refresh(&sys, "debian").unwrap().is_empty());
        assert_eq!(fake.commands().len(), 1);
        // Set up by hand: left alone.
        assert!(refresh(&sys, "manual").unwrap().is_empty());
    }

    #[test]
    fn refresh_adds_pam_env_to_an_older_authselect_profile() {
        let (_d, sys, fake) = testing::sys();
        let old = format!("session     required      pam_unix.so\n{}\n", units::PAM_LINE);
        put(&sys, "/etc/authselect/custom/lgp/system-auth", &old);
        put(&sys, "/etc/authselect/custom/lgp/password-auth", &old);
        fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
        let changed = refresh(&sys, "authselect:sssd").unwrap();
        assert_eq!(changed.len(), 3, "{changed:?}");
        for f in ["system-auth", "password-auth"] {
            let text = std::fs::read_to_string(sys.path(format!("/etc/authselect/custom/lgp/{f}"))).unwrap();
            assert_eq!(text, format!("{old}{}\n", units::PAM_ENV_LINE));
        }
        assert!(fake.ran("authselect apply-changes"), "{:?}", fake.commands());
        assert!(refresh(&sys, "authselect:sssd").unwrap().is_empty());
        assert_eq!(fake.commands().iter().filter(|c| c.starts_with("authselect apply-changes")).count(), 1);

        // Another profile is selected (the admin changed it): the files are
        // updated for later, but the selected profile is not touched.
        let (_d, sys, fake) = testing::sys();
        put(&sys, "/etc/authselect/custom/lgp/system-auth", &old);
        fake.respond("authselect current", 0, "sssd\n");
        refresh(&sys, "authselect:").unwrap();
        assert!(!fake.ran("authselect apply-changes"));
    }

    /// authselect's pam_faillock lines (RHEL 9 sssd profile), with an administrator's
    /// own line after them.
    const AUTHSELECT_FAILLOCK: &str = "\
auth        required                                     pam_faillock.so preauth silent                         {include if \"with-faillock\"}
auth        sufficient                                   pam_unix.so {if not \"without-nullok\":nullok}
auth        required                                     pam_faillock.so authfail                               {include if \"with-faillock\"}
account     required                                     pam_faillock.so                                        {include if \"with-faillock\"}
auth        required                                     pam_faillock.so authfail even_deny_root                {include if \"with-faillock\"}
# auth required pam_faillock.so preauth
";

    /// The example stack of pam_faillock(8).
    const MAN_PAGE_STACK: &str = "\
auth     required       pam_securetty.so
auth     required       pam_env.so
auth     required       pam_nologin.so
auth     [success=1 default=bad] pam_unix.so
auth     [default=die]  pam_faillock.so authfail
auth     sufficient     pam_faillock.so authsucc
auth     required       pam_deny.so
account  required       pam_unix.so
password required       pam_unix.so shadow
session  required       pam_selinux.so close
session  required       pam_loginuid.so
session  required       pam_unix.so
session  required       pam_selinux.so open
";

    #[test]
    fn only_authselects_own_faillock_lines_are_guarded_and_put_back() {
        let g = guarded_faillock_lines(AUTHSELECT_FAILLOCK).unwrap();
        let lines: Vec<&str> = g.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "{:<111} {{include if \"with-faillock\"}}",
                "auth        [success=ok auth_err=die default=ignore]     pam_faillock.so preauth silent local_users_only"
            )
        );
        assert_eq!(lines[1], AUTHSELECT_FAILLOCK.lines().nth(1).unwrap(), "other modules are left alone");
        assert!(lines[2].starts_with("auth        optional                                     pam_faillock.so authfail local_users_only "), "{}", lines[2]);
        assert!(lines[3].starts_with("account     optional                                     pam_faillock.so local_users_only "), "{}", lines[3]);
        // A line authselect does not ship is the administrator's: even_deny_root and `required` stay.
        assert_eq!(lines[4], AUTHSELECT_FAILLOCK.lines().nth(4).unwrap());
        assert_eq!(lines[5], "# auth required pam_faillock.so preauth", "comments are left alone");
        assert_eq!(guarded_faillock_lines(&g), None, "once");
        // And back, byte for byte (authselect's own layout).
        let back = stock_faillock_lines(&g).unwrap();
        assert_eq!(back, AUTHSELECT_FAILLOCK);
        assert_eq!(stock_faillock_lines(&back), None);
        // Without authselect's template (a plain /etc/pam.d line), nothing is touched.
        assert_eq!(guarded_faillock_line("account required pam_faillock.so"), None);
        assert_eq!(guarded_faillock_lines("auth required pam_unix.so\n"), None);
    }

    #[test]
    fn the_man_page_faillock_stack_comes_through_unchanged_and_is_reported() {
        let (_d, sys, _fake) = testing::sys();
        assert_eq!(guarded_faillock_lines(MAN_PAGE_STACK), None);
        let templated: String = MAN_PAGE_STACK.lines().map(|l| format!("{l:<100} {{include if \"with-faillock\"}}\n")).collect();
        assert_eq!(guarded_faillock_lines(&templated), None);
        put(&sys, "/etc/authselect/custom/lgp/system-auth", MAN_PAGE_STACK);
        assert!(guard_authselect_profile(&sys).unwrap().is_empty());
        assert!(unguard_authselect_profile(&sys).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/authselect/custom/lgp/system-auth")).unwrap(), MAN_PAGE_STACK);
        assert_eq!(
            unmanaged_faillock_lines(&sys).unwrap(),
            ["system-auth: auth     [default=die]  pam_faillock.so authfail", "system-auth: auth     sufficient     pam_faillock.so authsucc"]
        );
    }

    #[test]
    fn refresh_leaves_the_faillock_lines_alone() {
        let (_d, sys, fake) = testing::sys();
        let text = format!("{AUTHSELECT_FAILLOCK}{}\n{}\n", units::PAM_ENV_LINE, units::PAM_LINE);
        put(&sys, "/etc/authselect/custom/lgp/system-auth", &text);
        put(&sys, "/etc/authselect/custom/lgp/smartcard-auth", AUTHSELECT_FAILLOCK);
        fake.respond("authselect current", 0, "custom/lgp with-mkhomedir with-faillock\n");
        assert!(refresh(&sys, "authselect:").unwrap().is_empty());
        assert!(!fake.ran("authselect apply-changes"));
        assert_eq!(std::fs::read_to_string(sys.path("/etc/authselect/custom/lgp/smartcard-auth")).unwrap(), AUTHSELECT_FAILLOCK);
    }

    #[test]
    fn profile_presence_reads_the_common_files() {
        let (_, profile) = units::debian_pwhistory_profile(5);
        let files = |password: &'static str| move |f: &str| if f == "common-password" { password.to_owned() } else { String::new() };
        let plain = "password\t[success=ok ignore=ignore user_unknown=ignore module_unknown=ignore default=die]\tpam_pwhistory.so remember=5 use_authtok\n";
        let initial = "password  [success=ok ignore=ignore user_unknown=ignore module_unknown=ignore default=die]  pam_pwhistory.so remember=5\n";
        assert_eq!(profile_presence(&profile, &files(plain)), Presence::Active);
        assert_eq!(profile_presence(&profile, &files(initial)), Presence::Active, "the -Initial lines count too");
        assert_eq!(profile_presence(&profile, &files("#password\trequisite\tpam_pwhistory.so remember=5\n")), Presence::Absent);
        assert_eq!(profile_presence(&profile, &files("")), Presence::Absent);
        let two = "Name: x\nAuth-Type: Primary\nAuth:\n\trequired\tpam_a.so\nAccount-Type: Additional\nAccount:\n\toptional\tpam_b.so\n";
        let auth_only = |f: &str| if f == "common-auth" { "auth\trequired\tpam_a.so\n".into() } else { String::new() };
        assert_eq!(profile_presence(two, &auth_only), Presence::Partial);
    }

    #[test]
    fn records_what_was_there_before_join() {
        let (_d, sys, _fake) = testing::sys();
        put(&sys, "/etc/nsswitch.conf", "passwd: files sss\ngroup: files\n#shadow: files sss\nhosts: files sss\n");
        put(&sys, "/etc/pam.d/common-auth", "auth [success=2 default=ignore] pam_unix.so\nauth [success=1 default=ignore] pam_sss.so use_first_pass\n");
        put(&sys, "/etc/pam.d/common-session", "# session optional pam_mkhomedir.so\n");
        let b = record_before(&sys, Family::Debian).unwrap();
        assert_eq!(b, Before { nsswitch_sss: vec!["passwd".into()], pam_profiles: vec!["sss".into()] });
        assert!(record_before(&sys, Family::RedHat).unwrap().pam_profiles.is_empty());
    }

    #[test]
    fn debian_restore_disables_only_profiles_join_enabled() {
        let (_d, sys, fake) = testing::sys();
        let before = Before { nsswitch_sss: vec![], pam_profiles: vec!["mkhomedir".into()] };
        let mut w = Vec::new();
        restore(&sys, "debian", Some(&before), &[], &mut w).unwrap();
        assert_eq!(fake.commands(), ["pam-auth-update --remove lgp --disable sss"]);

        let before = Before { nsswitch_sss: vec![], pam_profiles: vec!["sss".into(), "mkhomedir".into()] };
        restore(&sys, "debian", Some(&before), &[], &mut w).unwrap();
        restore(&sys, "debian", None, &[], &mut w).unwrap();
        assert_eq!(fake.commands()[1..], ["pam-auth-update --remove lgp", "pam-auth-update --remove lgp"]);
        assert!(w.is_empty());

        fake.respond("pam-auth-update", 1, "boom");
        restore(&sys, "debian", None, &[], &mut w).unwrap();
        assert!(w[0].contains("pam-auth-update --remove lgp") && w[0].contains("boom"), "{w:?}");
    }

    /// AC1 (SUSE): join turns on pam_sss and pam_mkhomedir with pam-config, and leave
    /// turns off only what was off before (Leap 15.6: `pam-config -a --sss --mkhomedir`
    /// then `-d --sss --mkhomedir` leaves /etc/pam.d byte for byte as it was).
    #[test]
    fn suse_restore_turns_off_only_what_join_turned_on() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "pam-config");
        let leap = Distro::from_os_release("ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"");
        assert_eq!(configure(&sys, &leap, "", &mut |_| Ok(())).unwrap(), "suse");
        assert_eq!(fake.commands(), ["pam-config -a --sss --mkhomedir"]);

        put(&sys, "/etc/pam.d/common-session", "session optional pam_mkhomedir.so\n");
        let before = record_before(&sys, Family::Suse).unwrap();
        assert_eq!(before.pam_profiles, ["mkhomedir"]);
        let mut w = Vec::new();
        restore(&sys, "suse", Some(&before), &[], &mut w).unwrap();
        assert_eq!(fake.commands()[1..], ["pam-config -d --sss"]);
        // Both on before join: nothing to turn off. A join without a record: nothing either.
        restore(&sys, "suse", Some(&Before { nsswitch_sss: vec![], pam_profiles: vec!["sss".into(), "mkhomedir".into()] }), &[], &mut w).unwrap();
        restore(&sys, "suse", None, &[], &mut w).unwrap();
        assert_eq!(fake.commands().len(), 2);
        assert!(w.is_empty(), "{w:?}");

        fake.respond("pam-config", 1, "boom");
        restore(&sys, "suse", Some(&Before::default()), &[], &mut w).unwrap();
        assert!(w[0].contains("pam-config -d --sss --mkhomedir") && w[0].contains("boom"), "{w:?}");
        // A pam-config that fails at join (a common-* file that is no link) fails the join.
        let err = format!("{:#}", configure(&sys, &leap, "", &mut |_| Ok(())).unwrap_err());
        assert!(err.contains("pam-config could not add SSSD to PAM") && err.contains("pam-config -a --sss --mkhomedir") && err.contains("boom"), "{err}");
    }

    /// AC1: Tumbleweed and Leap 16 ship nsswitch.conf in /usr/etc only: join's `sss`
    /// goes in an /etc/nsswitch.conf made from it (which leave deletes), and what the
    /// vendor file already had counts as there before join.
    #[test]
    fn nsswitch_falls_back_to_suses_vendor_file() {
        let (_d, sys, _fake) = testing::sys();
        let vendor = include_str!("../tests/fixtures/pam/suse/tumbleweed/nsswitch.conf");
        put(&sys, VENDOR_NSSWITCH, vendor);
        assert_eq!(nsswitch_text(&sys).unwrap().as_deref(), Some(vendor));
        let with = nsswitch_with_sss(vendor).unwrap();
        assert!(with.contains("\npasswd:\t\tcompat systemd sss\n"), "{with}");
        put(&sys, "/etc/nsswitch.conf", "passwd: files sss\n");
        assert_eq!(nsswitch_text(&sys).unwrap().as_deref(), Some("passwd: files sss\n"), "/etc's comes first");
        assert_eq!(record_before(&sys, Family::Suse).unwrap().nsswitch_sss, ["passwd"]);
    }

    /// AC4: join's and leave's PAM steps on the real system it runs on, for a throwaway
    /// SUSE or Arch container (as root): `LGP_PAM_STEP=join`, then a logon through the
    /// edited stack, then `LGP_PAM_STEP=leave`. The record goes to /root/lgp-pam.json.
    /// Steps and results are in the pam-distros stream notes.
    #[test]
    #[ignore = "edits this system's PAM: run it in a container"]
    fn container_join_and_leave() {
        const RECORD: &str = "/root/lgp-pam.json";
        let sys = Sys::real(false);
        let mut w = Vec::new();
        match std::env::var("LGP_PAM_STEP").as_deref() {
            Ok("join") => {
                let distro = Distro::detect(&sys);
                let before = record_before(&sys, distro.family).unwrap();
                let how = configure(&sys, &distro, "", &mut |_| Ok(())).unwrap();
                let save = |edited: &[Edited]| sys.write_file(RECORD, &serde_json::to_vec(&(&how, &before, edited))?, 0o600);
                let out = edit_stack(&sys, &how, &[], &mut |e| save(e)).unwrap();
                save(&out.edited).unwrap();
                println!("how: {how}\nchanges: {:#?}\nwarnings: {:#?}", out.changes, out.warnings);
                assert!(out.warnings.is_empty() && !out.changes.is_empty(), "join must edit the stock stack without a warning");
            }
            Ok("refresh") => {
                let (how, before, edited): (String, Before, Vec<Edited>) = serde_json::from_slice(&sys.read_opt(RECORD).unwrap().unwrap()).unwrap();
                let out = edit_stack(&sys, &how, &edited, &mut |e| sys.write_file(RECORD, &serde_json::to_vec(&(&how, &before, e))?, 0o600)).unwrap();
                println!("changes: {:#?}\nwarnings: {:#?}", out.changes, out.warnings);
                assert!(out.warnings.is_empty() && out.changes.is_empty(), "lgp's lines must have stayed");
            }
            Ok("leave") => {
                let (how, before, edited): (String, Before, Vec<Edited>) = serde_json::from_slice(&sys.read_opt(RECORD).unwrap().unwrap()).unwrap();
                restore(&sys, &how, Some(&before), &edited, &mut w).unwrap();
                sys.remove_file(RECORD).unwrap();
                println!("warnings: {w:#?}");
                assert!(w.is_empty(), "leave must restore without a warning");
            }
            _ => panic!("set LGP_PAM_STEP to join, refresh or leave"),
        }
    }

    #[test]
    fn authselect_restore_falls_back_to_a_local_profile() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "authselect");
        put(&sys, "/etc/authselect/custom/lgp/system-auth", "auth sufficient pam_sss.so\n");
        // authselect 1.2 (RHEL 9): no `local` profile.
        fake.respond(
            "authselect list",
            0,
            "- minimal\t Local users only for minimal installations\n- sssd\t Enable SSSD\n- winbind\t Enable winbind\n- custom/lgp\t Enable SSSD\n",
        );
        // Not known (none before join): the local profile, and a warning naming it and how to pick another.
        let mut w = Vec::new();
        restore(&sys, "authselect:", None, &[], &mut w).unwrap();
        assert!(fake.ran("authselect select minimal --force"), "{:?}", fake.commands());
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("not known") && w[0].contains("selected `minimal`") && w[0].contains("authselect select <profile> --force"), "{w:?}");
        assert!(!sys.exists(AUTHSELECT_PROFILE_DIR));

        // lgp's own profile (recorded by a retry before issue #83) is not known either.
        let mut w = Vec::new();
        restore(&sys, "authselect:custom/lgp with-mkhomedir", None, &[], &mut w).unwrap();
        assert!(!fake.ran("authselect select custom/lgp"), "{:?}", fake.commands());
        assert!(w.len() == 1 && w[0].contains("not known") && w[0].contains("selected `minimal`"), "{w:?}");

        // A previous profile that still exists is restored as it was, without a warning.
        let mut w = Vec::new();
        restore(&sys, "authselect:sssd with-mkhomedir", None, &[], &mut w).unwrap();
        assert!(fake.ran("authselect select sssd with-mkhomedir --force"));
        assert!(w.is_empty(), "{w:?}");
        // authselect 1.3+ has `local`; a profile that is gone falls back to it.
        fake.respond("authselect list", 0, "- local\t Local users only\n- sssd\t Enable SSSD\n");
        restore(&sys, "authselect:nis", None, &[], &mut w).unwrap();
        assert!(fake.ran("authselect select local --force"));
        assert!(w.len() == 1 && w[0].contains("`nis`, is no longer available") && w[0].contains("selected `local`"), "{w:?}");
    }

    /// Issue #83: join records the profile before join, never lgp's own; an earlier,
    /// failed attempt's record wins over `authselect current`, and is recorded
    /// before authselect changes anything.
    #[test]
    fn configure_records_the_computers_profile_never_lgps() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "authselect");
        let rocky = Distro::from_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4");
        let selects = || fake.commands().iter().filter(|c| c.starts_with("authselect select")).count();
        let configure = |recorded: &str| {
            let (selected, mut at_record) = (selects(), None);
            let how = configure(&sys, &rocky, recorded, &mut |how| {
                at_record = Some((how.to_owned(), selects()));
                Ok(())
            })
            .unwrap();
            assert_eq!(at_record, Some((how.clone(), selected)), "recorded after authselect select ran, or not at all");
            assert_eq!(selects(), selected + 1);
            how
        };
        fake.respond("authselect current", 0, "sssd with-fingerprint\n");
        assert_eq!(configure(""), "authselect:sssd with-fingerprint");
        // An earlier attempt's record wins.
        fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
        assert_eq!(configure("authselect:sssd with-fingerprint"), "authselect:sssd with-fingerprint");
        assert_eq!(configure("authselect:"), "authselect:");
        // No record and lgp's own profile selected: not known.
        assert_eq!(configure(""), "authselect:");
        assert_eq!(configure("authselect:custom/lgp"), "authselect:");
    }

    #[test]
    fn failed_authselect_restore_is_a_warning_and_keeps_the_profile() {
        let (_d, sys, fake) = testing::sys();
        put(&sys, "/etc/authselect/custom/lgp/system-auth", "auth sufficient pam_sss.so\n");
        fake.respond("authselect list", 0, "- minimal\t Local users only\n");
        fake.respond("authselect select", 1, "[error] Unable to get profile information");
        let mut w = Vec::new();
        restore(&sys, "authselect:", None, &[], &mut w).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("authselect select minimal --force") && w[0].contains("custom/lgp"), "{w:?}");
        assert!(sys.exists(AUTHSELECT_PROFILE_DIR));
    }

    #[test]
    fn nsswitch_restore_skips_authselect_symlinks_and_old_joins() {
        let (_d, sys, _fake) = testing::sys();
        put(&sys, "/etc/authselect/nsswitch.conf", "passwd: sss files\n");
        std::os::unix::fs::symlink(sys.path("/etc/authselect/nsswitch.conf"), sys.path("/etc/nsswitch.conf")).unwrap();
        let mut w = Vec::new();
        restore_nsswitch(&sys, Some(&Before::default()), &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/authselect/nsswitch.conf")).unwrap(), "passwd: sss files\n");

        std::fs::remove_file(sys.path("/etc/nsswitch.conf")).unwrap();
        put(&sys, "/etc/nsswitch.conf", "passwd: files sss\n");
        restore_nsswitch(&sys, None, &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/nsswitch.conf")).unwrap(), "passwd: files sss\n");
        restore_nsswitch(&sys, Some(&Before::default()), &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/nsswitch.conf")).unwrap(), "passwd: files\n");
        assert!(w.is_empty());
    }
}
