//! Mandatory access control mode (Linux > Local Account Security): SELinux's
//! global mode, and AppArmor profiles in complain mode.
//!
//! | Policy | Linux |
//! |---|---|
//! | SELinux mode | `setenforce 1` or `0`, and the `SELINUX=` line of `/etc/selinux/config`, marked by a comment above it |
//! | AppArmor profiles in complain mode | a symlink per profile in `/etc/apparmor.d/force-complain` (apparmor_parser loads such a profile in complain mode whenever it loads it, at boot too), then `apparmor_parser -r -C` |
//!
//! Both weaken confinement, so the revert must be exact. lgp records what it changes
//! before it changes it, and puts back only what it recorded: [`restore_selinux_line`]
//! returns the saved `SELINUX=` line byte for byte, and [`restore_profiles`] removes only
//! the force-complain symlinks lgp created. A failed `setenforce` or `apparmor_parser`
//! undoes that change and leaves the record as it was. lgp never writes
//! `SELINUX=disabled`, and never enables or disables SELinux or AppArmor.

use super::{Cse, CseCtx, Outcome};
use crate::sys::{Cmd, CmdOut, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;

pub const ID: &str = "mac-mode";
pub const SELINUX_CONFIG: &str = "/etc/selinux/config";
/// Present only while SELinux is enabled (selinuxfs): `1` enforcing, `0` permissive.
pub const SELINUX_ENFORCE: &str = "/sys/fs/selinux/enforce";
/// `Y` while AppArmor is enabled.
pub const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
pub const APPARMOR_DIR: &str = "/etc/apparmor.d";
pub const FORCE_COMPLAIN_DIR: &str = "/etc/apparmor.d/force-complain";
/// The comment lgp puts right above the `SELINUX=` line it sets.
pub const SELINUX_MARK: &str = "# Set by Linux Group Policy (lgp), policy \"SELinux mode\": the line below is put back as it was when the policy goes.";
const SELINUX_KEY: &str = "SELINUX=";
const SELINUX_DISABLED: &str = "SELinux is disabled; enabling it needs a relabel and reboot, which lgp does not do";

/// The records [`restore_selinux_line`] and [`restore_profiles`] work from: a revert
/// puts back only what is recorded here, never what someone else set.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MacState {
    pub selinux: Option<SelinuxRecord>,
    /// Profiles whose force-complain symlink lgp created (and so may remove).
    pub complain: Vec<String>,
}

/// The `SELINUX=` line lgp replaced in [`SELINUX_CONFIG`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelinuxRecord {
    /// The line before lgp changed it, exactly (without its line ending); None: the file had none.
    pub line: Option<String>,
    /// The line lgp wrote in its place.
    pub written: String,
    /// The mode SELinux ran in before lgp: a revert needs a mode for `setenforce` when the
    /// original line names none.
    pub enforcing: bool,
}

pub struct MacMode;

impl Cse for MacMode {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "AppArmor and SELinux Mode"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut st: MacState = ctx.state.cse_get(ID);
        let mut errors = Vec::new();

        let p = ctx.settings.policy("SelinuxMode");
        let mode = if !p.enabled() {
            Some(None)
        } else {
            match p.choice("Mode") {
                Ok(v) if v == "enforcing" => Some(Some(true)),
                Ok(v) if v == "permissive" => Some(Some(false)),
                Ok(v) | Err(v) => {
                    ctx.warnings.push(format!("SELinux mode: unknown mode {v:?}; nothing changed"));
                    None
                }
            }
        };
        if let Some(wanted) = mode {
            if let Err(e) = selinux(ctx, &mut st, wanted) {
                errors.push(format!("SELinux: {e:#}"));
            }
        }

        let p = ctx.settings.policy("AppArmorComplainProfiles");
        let mut profiles: Vec<String> = Vec::new();
        if p.enabled() {
            for raw in p.list("Profiles") {
                let name = raw.trim();
                if !valid_profile_name(name) {
                    ctx.warnings.push(format!("refused the AppArmor profile name {raw:?}: give the file name of a profile in {APPARMOR_DIR}, without / or .."));
                } else if !profiles.iter().any(|n| n == name) {
                    profiles.push(name.to_owned());
                }
            }
        }
        if let Err(e) = apparmor(ctx, &mut st, &profiles) {
            errors.push(format!("AppArmor: {e:#}"));
        }

        ctx.state.cse_set(ID, &st);
        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }
        Ok(Outcome::Applied)
    }
}

// ------------------------------------------------------------------- SELinux

fn mode_name(enforcing: bool) -> &'static str {
    if enforcing {
        "enforcing"
    } else {
        "permissive"
    }
}

/// SELinux's mode now: Some(true) enforcing, Some(false) permissive, None when it is
/// disabled (no selinuxfs, or `getenforce` says Disabled).
fn selinux_running(sys: &Sys) -> Result<Option<bool>> {
    let Some(v) = sys.read_string_opt(SELINUX_ENFORCE)? else {
        return Ok(None);
    };
    if sys.have("getenforce") {
        let out = sys.query(Cmd::new("getenforce"))?;
        if out.ok() && out.stdout.trim().eq_ignore_ascii_case("disabled") {
            return Ok(None);
        }
    }
    Ok(match v.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    })
}

/// The `SELINUX=` line libselinux reads at boot: its byte range in `text`, without the
/// line ending. libselinux (selinux_getenforcemode) takes the first line that starts with
/// `SELINUX=` and has a value it knows, and skips lines with any other value.
pub fn selinux_line(text: &str) -> Option<Range<usize>> {
    let mut at = 0;
    for l in text.split_inclusive('\n') {
        let body = l.strip_suffix('\n').unwrap_or(l);
        let v = line_value(body);
        if body.starts_with(SELINUX_KEY) && ["enforcing", "permissive", "disabled"].iter().any(|m| v.starts_with(m)) {
            return Some(at..at + body.len());
        }
        at += l.len();
    }
    None
}

/// The value of a `SELINUX=` line as libselinux compares it: by prefix, ignoring case,
/// after leading blanks.
fn line_value(line: &str) -> String {
    line.strip_prefix(SELINUX_KEY).unwrap_or_default().trim_start().to_ascii_lowercase()
}

/// The mode a `SELINUX=` line names: Some(true) enforcing, Some(false) permissive,
/// None for disabled.
fn line_mode(line: &str) -> Option<bool> {
    let v = line_value(line);
    if v.starts_with("enforcing") {
        Some(true)
    } else if v.starts_with("permissive") {
        Some(false)
    } else {
        None
    }
}

/// Whether the `SELINUX=` line of `text` disables SELinux.
fn names_disabled(text: &str) -> bool {
    selinux_line(text).is_some_and(|r| line_value(&text[r]).starts_with("disabled"))
}

/// `text` with its `SELINUX=` line set to `enforcing`'s mode, marked by
/// [`SELINUX_MARK`] above it; a file without the line gets both at the top (the first
/// line is the one libselinux reads). Returns the new text, the line replaced and the
/// line written. Every other byte stays as it was.
pub fn set_selinux_line(text: &str, enforcing: bool) -> (String, Option<String>, String) {
    let written = format!("{SELINUX_KEY}{}", mode_name(enforcing));
    match selinux_line(text) {
        Some(r) => (format!("{}{SELINUX_MARK}\n{written}{}", &text[..r.start], &text[r.end..]), Some(text[r].to_owned()), written),
        None => (format!("{SELINUX_MARK}\n{written}\n{text}"), None, written),
    }
}

/// `text` with lgp's edit undone, the inverse of [`set_selinux_line`]: the marked line
/// back to the line it replaced, byte for byte, or taken out with its mark when the file
/// had none. A line that is not the one lgp wrote is someone else's and stays: only lgp's
/// mark goes, and the bool is false.
pub fn restore_selinux_line(text: &str, rec: &SelinuxRecord) -> (String, bool) {
    let mark = format!("{SELINUX_MARK}\n");
    if let Some(r) = selinux_line(text) {
        let start = r.start.saturating_sub(mark.len());
        let marked = text[..r.start].ends_with(&mark) && (start == 0 || text[..start].ends_with('\n'));
        if marked && text[r.clone()] == rec.written {
            return match &rec.line {
                Some(line) => (format!("{}{line}{}", &text[..start], &text[r.end..]), true),
                None => {
                    let end = if text[r.end..].starts_with('\n') { r.end + 1 } else { r.end };
                    (format!("{}{}", &text[..start], &text[end..]), true)
                }
            };
        }
    }
    let mut at = 0;
    for l in text.split_inclusive('\n') {
        if l.strip_suffix('\n').unwrap_or(l) == SELINUX_MARK {
            return (format!("{}{}", &text[..at], &text[at + l.len()..]), false);
        }
        at += l.len();
    }
    (text.to_owned(), false)
}

fn setenforce(sys: &Sys, enforcing: bool) -> Result<()> {
    let arg = if enforcing { "1" } else { "0" };
    let out = sys.exec(Cmd::new("setenforce").arg(arg))?;
    if !out.ok() {
        bail!("`setenforce {arg}` failed, so nothing changed: {}", out.error_text());
    }
    Ok(())
}

/// Makes SELinux's mode `wanted` (None: back to what it was before lgp). The running
/// mode changes first, then the file; if the file cannot be written the mode goes back.
fn selinux(ctx: &mut CseCtx, st: &mut MacState, wanted: Option<bool>) -> Result<()> {
    if wanted.is_none() && st.selinux.is_none() {
        return Ok(());
    }
    let running = selinux_running(ctx.sys)?;
    let Some(bytes) = ctx.sys.read_opt(SELINUX_CONFIG)? else {
        if wanted.is_some() {
            ctx.warnings.push(if running.is_none() { SELINUX_DISABLED.to_owned() } else { format!("{SELINUX_CONFIG} does not exist; nothing changed") });
        }
        if st.selinux.take().is_some() {
            ctx.warnings.push(format!("{SELINUX_CONFIG} is gone, so lgp has no SELINUX= line to put back"));
        }
        return Ok(());
    };
    let Ok(text) = String::from_utf8(bytes) else {
        ctx.warnings.push(format!("{SELINUX_CONFIG} is not UTF-8 text; nothing changed"));
        return Ok(());
    };

    let (pristine, ours) = match &st.selinux {
        Some(rec) => restore_selinux_line(&text, rec),
        None => (text.clone(), true),
    };
    if !ours {
        ctx.warnings.push(format!("the SELINUX= line of {SELINUX_CONFIG} was changed since lgp set it: that line stays"));
    }
    let line = selinux_line(&pristine).map(|r| pristine[r].to_owned());
    let named = line.as_deref().and_then(line_mode);
    let (new_text, rec, target) = match wanted {
        Some(_) if running.is_none() || names_disabled(&pristine) => {
            ctx.warnings.push(SELINUX_DISABLED.to_owned());
            return Ok(());
        }
        Some(w) if named == Some(w) => (pristine, None, Some(w)),
        Some(w) => {
            let (t, before, written) = set_selinux_line(&pristine, w);
            let enforcing = st.selinux.as_ref().map(|r| r.enforcing).or(running).unwrap_or(true);
            (t, Some(SelinuxRecord { line: before, written, enforcing }), Some(w))
        }
        None => (pristine, None, named.or(st.selinux.as_ref().map(|r| r.enforcing))),
    };
    if names_disabled(&new_text) && !names_disabled(&text) {
        bail!("refusing to write SELINUX=disabled to {SELINUX_CONFIG}");
    }

    let mut was = None;
    if let (Some(now), Some(t)) = (running, target) {
        if now != t {
            setenforce(ctx.sys, t)?;
            was = Some(now);
        }
    }
    if new_text != text {
        let mode = std::fs::metadata(ctx.sys.path(SELINUX_CONFIG)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
        if let Err(e) = ctx.sys.write_file(SELINUX_CONFIG, new_text.as_bytes(), mode) {
            if let Some(now) = was {
                let _ = setenforce(ctx.sys, now);
            }
            return Err(e);
        }
        let now = selinux_line(&new_text).map_or("no SELINUX= line".to_owned(), |r| new_text[r].to_owned());
        let before = selinux_line(&text).map_or("no SELINUX= line".to_owned(), |r| text[r].to_owned());
        ctx.changes.push(match &rec {
            Some(_) => format!("{SELINUX_CONFIG}: {now} (was {before})"),
            None => format!("{SELINUX_CONFIG}: put back the original line, {now} (was {before})"),
        });
    }
    if let (Some(now), Some(t)) = (was, target) {
        ctx.changes.push(format!("SELinux mode: {} -> {} (setenforce {})", mode_name(now), mode_name(t), u8::from(t)));
    }
    st.selinux = rec;
    Ok(())
}

// ------------------------------------------------------------------ AppArmor

/// A profile name lgp accepts: the name of a file in [`APPARMOR_DIR`], never a path.
pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty() && name != "." && !name.contains('/') && !name.contains("..") && !name.chars().any(char::is_control)
}

fn profile_file(name: &str) -> String {
    format!("{APPARMOR_DIR}/{name}")
}

fn complain_link(name: &str) -> String {
    format!("{FORCE_COMPLAIN_DIR}/{name}")
}

/// Whether the force-complain entry of `name` is the symlink lgp makes: to the profile's
/// file by absolute path, so that it is readable. apparmor_parser checks the entry with
/// access(R_OK), so a dangling link would not count.
fn is_our_link(sys: &Sys, name: &str) -> bool {
    std::fs::read_link(sys.path(complain_link(name))).is_ok_and(|t| t.as_os_str() == profile_file(name).as_str())
}

fn make_link(sys: &Sys, name: &str) -> Result<()> {
    if sys.dry_run {
        return Ok(());
    }
    let link = sys.path(complain_link(name));
    std::os::unix::fs::symlink(profile_file(name), &link).with_context(|| format!("cannot create {}", link.display()))
}

fn apparmor_parser(sys: &Sys, name: &str, complain: bool) -> Result<CmdOut> {
    let flags: &[&str] = if complain { &["-r", "-C"] } else { &["-r"] };
    sys.exec(Cmd::new("apparmor_parser").args(flags.iter().copied()).arg(profile_file(name)))
}

/// Puts the profiles in `wanted` in complain mode; the others lgp put there leave it
/// first, through [`restore_profiles`].
fn apparmor(ctx: &mut CseCtx, st: &mut MacState, wanted: &[String]) -> Result<()> {
    if wanted.is_empty() && st.complain.is_empty() {
        return Ok(());
    }
    let enabled = ctx.sys.read_string_opt(APPARMOR_ENABLED)?.is_some_and(|v| v.trim() == "Y");
    let parser = ctx.sys.have("apparmor_parser");
    if !wanted.is_empty() && !(enabled && parser) {
        let why = if enabled { "apparmor_parser is not installed".to_owned() } else { format!("AppArmor is not enabled ({APPARMOR_ENABLED} is not Y)") };
        ctx.warnings.push(format!("{why}; nothing changed"));
        return Ok(());
    }
    let mut failed = restore_profiles(ctx, st, wanted, enabled && parser);
    for name in wanted {
        if !ctx.sys.path(profile_file(name)).is_file() {
            ctx.warnings.push(format!("there is no AppArmor profile {name} in {APPARMOR_DIR}; ignored"));
            continue;
        }
        if std::fs::symlink_metadata(ctx.sys.path(complain_link(name))).is_ok() {
            // lgp's from an earlier refresh, or someone else's: in complain mode already,
            // and someone else's is never lgp's to remove.
            continue;
        }
        if !ctx.sys.path(FORCE_COMPLAIN_DIR).is_dir() {
            ctx.warnings.push(format!("{FORCE_COMPLAIN_DIR} does not exist, so {name} stays as it is"));
            continue;
        }
        if let Err(e) = make_link(ctx.sys, name) {
            failed.push(format!("{e:#}"));
            continue;
        }
        let out = apparmor_parser(ctx.sys, name, true)?;
        if !out.ok() {
            let _ = ctx.sys.remove_file(complain_link(name));
            failed.push(format!("`apparmor_parser -r -C {}` failed, so {name} stays as it was: {}", profile_file(name), out.error_text()));
            continue;
        }
        st.complain.push(name.clone());
        ctx.changes.push(format!("AppArmor profile {name}: complain mode (was the mode its file sets); force-complain symlink, apparmor_parser -r -C"));
    }
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

/// Takes the profiles lgp put in complain mode, other than `keep`, out of it: removes
/// the symlink lgp created and reloads the profile as its file says (`reload`: AppArmor
/// is on). Only symlinks recorded as lgp's, still pointing where lgp pointed them, are
/// removed; one removed or replaced since is forgotten. A failed reload puts the symlink
/// back and keeps the record. Returns the errors.
pub fn restore_profiles(ctx: &mut CseCtx, st: &mut MacState, keep: &[String], reload: bool) -> Vec<String> {
    let mut failed = Vec::new();
    for name in st.complain.clone() {
        if !is_our_link(ctx.sys, &name) {
            st.complain.retain(|n| *n != name);
            continue;
        }
        if keep.contains(&name) {
            continue;
        }
        if let Err(e) = ctx.sys.remove_file(complain_link(&name)) {
            failed.push(format!("{e:#}"));
            continue;
        }
        if reload && ctx.sys.path(profile_file(&name)).is_file() {
            let out = match apparmor_parser(ctx.sys, &name, false) {
                Ok(out) => out,
                Err(e) => CmdOut { code: -1, stdout: String::new(), stderr: format!("{e:#}") },
            };
            if !out.ok() {
                let back = make_link(ctx.sys, &name).err().map(|e| format!(" ({e:#})")).unwrap_or_default();
                failed.push(format!("`apparmor_parser -r {}` failed, so {name} stays in complain mode{back}: {}", profile_file(&name), out.error_text()));
                continue;
            }
        }
        st.complain.retain(|n| *n != name);
        ctx.changes.push(format!("AppArmor profile {name}: the mode its file sets (was complain); removed lgp's force-complain symlink, apparmor_parser -r"));
    }
    failed
}

#[cfg(test)]
mod tests;
