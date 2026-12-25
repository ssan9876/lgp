//! Mandatory access control mode (Linux > Security): SELinux's
//! global mode, and AppArmor profiles in complain mode.
//!
//! | Policy | Linux |
//! |---|---|
//! | SELinux mode | `setenforce 1` or `0`, and the `SELINUX=` line of `/etc/selinux/config`, marked by a comment above it that holds the line it replaced |
//! | AppArmor profiles in complain mode | a symlink per profile in `/etc/apparmor.d/force-complain` (apparmor_parser loads such a profile in complain mode whenever it loads it, at boot too), then `apparmor_parser -r -C` |
//!
//! Both weaken confinement, so the revert must be exact. lgp saves its record of a change
//! to disk ([`checkpoint`]) before it makes the change, so a crash or kill in between
//! still leaves it what to put back, and it puts back only what it recorded:
//! [`restore_selinux_line`] returns the replaced `SELINUX=` line byte for byte, and
//! [`restore_profiles`] removes only the force-complain symlinks lgp created (the same
//! file, by device, inode and change time). A failed `setenforce` or `apparmor_parser` undoes that
//! change, never towards permissive or complain. lgp never writes `SELINUX=disabled`,
//! and never enables or disables SELinux or AppArmor.

use super::{Cse, CseCtx, Outcome};
use crate::sys::{Cmd, CmdOut, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub const ID: &str = "mac-mode";
pub const SELINUX_CONFIG: &str = "/etc/selinux/config";
/// Present only while SELinux is enabled (selinuxfs): `1` enforcing, `0` permissive.
pub const SELINUX_ENFORCE: &str = "/sys/fs/selinux/enforce";
/// A new random id at each boot: tells whether a recorded running mode is from this boot.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// Its `btime` line is when this boot began, in seconds since the epoch.
pub const PROC_STAT: &str = "/proc/stat";
/// `Y` while AppArmor is enabled.
pub const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
pub const APPARMOR_DIR: &str = "/etc/apparmor.d";
pub const FORCE_COMPLAIN_DIR: &str = "/etc/apparmor.d/force-complain";
/// A readable entry here (aa-disable makes a symlink) makes apparmor_parser skip the
/// profile of that name, with exit 0: it is not loaded at all.
pub const DISABLE_DIR: &str = "/etc/apparmor.d/disable";
/// The start of the comment lgp puts right above the `SELINUX=` line it sets. The rest
/// of the comment is the line it replaced ([`NO_LINE`] when there was none), so lgp's
/// line can be undone exactly even when its record was lost.
pub const SELINUX_MARK: &str = "# Set by Linux Group Policy (lgp), policy \"SELinux mode\". Put back when the policy goes: ";
const NO_LINE: &str = "none";
/// The only lines lgp writes.
const LGP_LINES: [&str; 2] = ["SELINUX=enforcing", "SELINUX=permissive"];
const SELINUX_KEY: &str = "SELINUX=";
const SELINUX_DISABLED: &str = "SELinux is disabled; enabling it needs a relabel and reboot, which lgp does not do";

/// The records [`restore_selinux_line`] and [`restore_profiles`] work from: a revert
/// puts back only what is recorded here, never what someone else set.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MacState {
    /// The `SELINUX=` line lgp replaced in [`SELINUX_CONFIG`].
    pub selinux: Option<SelinuxRecord>,
    /// SELinux's mode (`enforcing`, `permissive`) before lgp first changed SELinux
    /// ([`mode_before_lgp`]): what a revert returns to, while it is still this boot
    /// ([`put_back_mode`]).
    pub selinux_mode: Option<String>,
    /// The boot ([`BOOT_ID`]) `selinux_mode` was recorded in; only set with it. None in
    /// a record from before lgp kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_boot: Option<String>,
    /// A boot ([`BOOT_ID`]) lgp saw start from its own `SELINUX=` line ([`note_line_boot`]),
    /// so that a hand edit of that line later in the boot does not change the mode lgp
    /// takes for the one before it ([`mode_before_lgp`]). None in state from before lgp kept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux_line_boot: Option<String>,
    /// The force-complain symlinks lgp created.
    pub complain: Vec<ComplainLink>,
}

/// The `SELINUX=` line lgp replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelinuxRecord {
    /// The line before lgp changed it, exactly (without its line ending); None: the file had none.
    pub line: Option<String>,
    /// The line lgp wrote in its place.
    pub written: String,
}

/// What tells one file from another at the same path: device and inode, and the change
/// time, since a file system may give a freed inode to the next file (ext4 often hands it
/// to the next symlink). A symlink's change time moves only when the link is made or
/// renamed, which is why it tells lgp's link from one made later in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkId {
    pub dev: u64,
    pub ino: u64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

/// A force-complain symlink lgp created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplainLink {
    pub name: String,
    /// Which file the symlink is: a link with lgp's target but another id is someone
    /// else's. None while lgp is making it (recorded first, the file not there yet).
    #[serde(default)]
    pub id: Option<LinkId>,
    /// lgp took the symlink away and the profile still needs `apparmor_parser -r` to
    /// leave complain mode.
    #[serde(default)]
    pub reload: bool,
    /// The symlink changed since lgp made it, so lgp can no longer tell it from someone
    /// else's: it is never removed or reloaded, and the record is kept only so that the
    /// revert can still name it.
    #[serde(default)]
    pub unrecognised: bool,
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
        let mut st: MacState = ctx.state.cse_get(ID)?;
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

/// Saves the state with `st` as it is now, before the change `st` records: a crash or
/// kill between the change and the end of the refresh then loses no record. A record
/// that cannot be saved stops the change.
fn checkpoint(ctx: &mut CseCtx, st: &MacState) -> Result<()> {
    ctx.state.cse_set(ID, st);
    ctx.state.save(ctx.sys).context("cannot save lgp's record of the change first, so nothing changed")
}

// ------------------------------------------------------------------- SELinux

fn mode_name(enforcing: bool) -> &'static str {
    if enforcing {
        "enforcing"
    } else {
        "permissive"
    }
}

fn parse_mode(s: &str) -> Option<bool> {
    match s {
        "enforcing" => Some(true),
        "permissive" => Some(false),
        _ => None,
    }
}

fn boot_id(sys: &Sys) -> Option<String> {
    sys.read_string_opt(BOOT_ID).ok().flatten().map(|b| b.trim().to_owned()).filter(|b| !b.is_empty())
}

/// The running mode recorded in `st` if it is this boot's, else None: a reboot starts
/// SELinux in the config file's mode, so a mode recorded in another boot is not the one
/// to put back. A record without a boot id cannot be dated, so it counts as another
/// boot's only when SELinux runs the mode the restored line (`named`) names: dropping it
/// then runs no `setenforce` the admin would not expect.
fn recorded_mode(st: &MacState, boot: Option<&str>, running: Option<bool>, named: Option<bool>) -> Option<bool> {
    let mode = st.selinux_mode.as_deref().and_then(parse_mode)?;
    let this_boot = match st.selinux_boot.as_deref() {
        Some(b) => boot == Some(b),
        None => running != named,
    };
    this_boot.then_some(mode)
}

/// The running mode a revert puts back: the recorded one while it is this boot's, else
/// the restored line's (`named`), which the next boot starts in anyway.
fn put_back_mode(st: &MacState, boot: Option<&str>, running: Option<bool>, named: Option<bool>) -> Option<bool> {
    recorded_mode(st, boot, running, named).or(named)
}

/// Forgets a recorded running mode that is not this boot's, so that the next change lgp
/// makes records the one to put back in this boot afresh ([`mode_before_lgp`]).
fn drop_stale_mode(st: &mut MacState, boot: Option<&str>, running: Option<bool>, named: Option<bool>) {
    if st.selinux_mode.is_some() && recorded_mode(st, boot, running, named).is_none() {
        forget_mode(st);
    }
}

/// The mode to record as SELinux's before lgp, at a change with no record from this boot.
/// When this boot started from lgp's own `SELINUX=` line, the running mode may be the one
/// that line booted into, lgp's doing rather than the admin's: taking it would make a
/// later revert `setenforce` against the line it puts back. So it is the restored line's
/// mode (`named`), which the next boot starts in anyway; else the running mode.
/// It counts as started from lgp's line when lgp's line is in force now (`intact`), or
/// when lgp saw this boot start from it ([`note_line_boot`]): a hand edit of lgp's line
/// since does not change the mode the boot started in.
fn mode_before_lgp(st: &MacState, boot: Option<&str>, intact: bool, named: Option<bool>, now: bool) -> Option<bool> {
    let seen = boot.is_some() && st.selinux_line_boot.as_deref() == boot;
    if intact || seen {
        named
    } else {
        Some(now)
    }
}

/// When this boot began, in seconds since the epoch (`btime` of [`PROC_STAT`]).
fn boot_time(sys: &Sys) -> Option<f64> {
    let stat = sys.read_string_opt(PROC_STAT).ok().flatten()?;
    stat.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()
}

/// Whether [`SELINUX_CONFIG`] has not changed since this boot began: its change time,
/// which every write, rename and chmod moves and no tool sets back, is before the boot
/// time. Only a wall clock stepped forward during the boot (a slow hardware clock set by
/// NTP) can make a change after the boot began look older.
fn config_unchanged_since_boot(sys: &Sys) -> bool {
    let Some(btime) = boot_time(sys) else {
        return false;
    };
    std::fs::metadata(sys.path(SELINUX_CONFIG)).is_ok_and(|m| (m.ctime() as f64 + m.ctime_nsec() as f64 / 1e9) < btime)
}

/// Records this boot as started from lgp's own `SELINUX=` line when that line is in force
/// (`intact`) in a config unchanged since the boot began, so a later hand edit of the line
/// in this boot does not hide it ([`mode_before_lgp`]). Without such a refresh before the
/// edit lgp cannot tell, and goes by the file as it is. A boot recorded earlier that is
/// not this one is forgotten.
fn note_line_boot(sys: &Sys, st: &mut MacState, boot: Option<&str>, intact: bool) {
    if intact && boot.is_some() && config_unchanged_since_boot(sys) {
        st.selinux_line_boot = boot.map(str::to_owned);
    } else if st.selinux_line_boot.as_deref() != boot {
        st.selinux_line_boot = None;
    }
}

fn forget_mode(st: &mut MacState) {
    st.selinux_mode = None;
    st.selinux_boot = None;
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

/// The lines of `text` with their byte offset, without line endings.
fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split_inclusive('\n').scan(0, |at, l| {
        let start = *at;
        *at += l.len();
        Some((start, l.strip_suffix('\n').unwrap_or(l)))
    })
}

/// The blanks C's isspace() skips (libselinux): ASCII only.
fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// The value of a `SELINUX=` line as libselinux compares it: by prefix, ignoring case,
/// after leading blanks.
fn line_value(line: &str) -> String {
    line.strip_prefix(SELINUX_KEY).unwrap_or_default().trim_start_matches(is_blank).to_ascii_lowercase()
}

/// The `SELINUX=` line libselinux reads at boot: its byte range in `text`, without the
/// line ending. libselinux (selinux_getenforcemode) takes the first line that starts with
/// `SELINUX=` and has a value it knows, and skips lines with any other value.
pub fn selinux_line(text: &str) -> Option<Range<usize>> {
    lines(text).find_map(|(at, body)| {
        let v = line_value(body);
        (body.starts_with(SELINUX_KEY) && ["enforcing", "permissive", "disabled"].iter().any(|m| v.starts_with(m))).then(|| at..at + body.len())
    })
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

fn mark_line(original: Option<&str>) -> String {
    format!("{SELINUX_MARK}{}", original.unwrap_or(NO_LINE))
}

/// `text` with its `SELINUX=` line set to `enforcing`'s mode, marked by [`mark_line`]
/// above it; a file without the line gets both at the top (the first line is the one
/// libselinux reads). Every other byte stays as it was.
pub fn set_selinux_line(text: &str, enforcing: bool) -> (String, SelinuxRecord) {
    let written = format!("{SELINUX_KEY}{}", mode_name(enforcing));
    match selinux_line(text) {
        Some(r) => {
            let line = text[r.clone()].to_owned();
            (format!("{}{}\n{written}{}", &text[..r.start], mark_line(Some(&line)), &text[r.end..]), SelinuxRecord { line: Some(line), written })
        }
        None => (format!("{}\n{written}\n{text}", mark_line(None)), SelinuxRecord { line: None, written }),
    }
}

/// `text` with lgp's edit undone, the inverse of [`set_selinux_line`]: lgp's line and its
/// mark back to the line they replaced, byte for byte, or taken out when there was none.
/// The line put back is the recorded one, or, without a record, the one the mark names:
/// lgp's own line is never taken for the original. With a record, lgp's line is undone
/// also when its mark is gone (a tool that strips comments). A file converted to CRLF
/// since keeps its line ends. A line that lgp did not write is someone else's and stays:
/// only the mark goes, and the bool is false. With a record, lgp's line is the one it
/// recorded writing, so a hand edit to the other mode's plain line is someone else's too.
pub fn restore_selinux_line(text: &str, rec: Option<&SelinuxRecord>) -> (String, bool) {
    if let Some(r) = selinux_line(text) {
        let line = &text[r.clone()];
        let (body, cr) = match line.strip_suffix('\r') {
            Some(body) => (body, true),
            None => (line, false),
        };
        // `start` onwards (lgp's mark, if any, and its line) replaced by `original`.
        let put_back = |start: usize, original: Option<String>| match original {
            Some(l) => {
                let cr = if cr && !l.ends_with('\r') { "\r" } else { "" };
                format!("{}{l}{cr}{}", &text[..start], &text[r.end..])
            }
            None => {
                let end = if text[r.end..].starts_with('\n') { r.end + 1 } else { r.end };
                format!("{}{}", &text[..start], &text[end..])
            }
        };
        let above = text[..r.start].strip_suffix('\n').map(|t| {
            let s = t.rfind('\n').map_or(0, |i| i + 1);
            (s, &t[s..])
        });
        match (above.and_then(|(s, m)| m.strip_prefix(SELINUX_MARK).map(|said| (s, said))), rec) {
            (Some((s, said)), rec) => {
                let original = match rec {
                    Some(rec) => Some(rec.line.clone()),
                    None if said.trim_end_matches('\r') == NO_LINE => Some(None),
                    None if said.starts_with(SELINUX_KEY) => Some(Some(said.to_owned())),
                    None => None,
                };
                let lgps = match rec {
                    Some(rec) => body == rec.written,
                    None => LGP_LINES.contains(&body),
                };
                if let (Some(original), true) = (original, lgps) {
                    return (put_back(s, original), true);
                }
            }
            // The mark may have been moved away from the line rather than stripped.
            (None, Some(rec)) if body == rec.written => {
                let restored = put_back(r.start, rec.line.clone());
                return (drop_mark(&restored).unwrap_or(restored), true);
            }
            (None, _) => {}
        }
    }
    match drop_mark(text) {
        Some(t) => (t, false),
        None => (text.to_owned(), true),
    }
}

/// `text` without its first lgp mark line, or None when it has none.
fn drop_mark(text: &str) -> Option<String> {
    let (at, l) = lines(text).find(|(_, l)| l.starts_with(SELINUX_MARK))?;
    let end = (at + l.len() + 1).min(text.len());
    Some(format!("{}{}", &text[..at], &text[end..]))
}

fn setenforce(sys: &Sys, enforcing: bool) -> Result<()> {
    let arg = if enforcing { "1" } else { "0" };
    let out = sys.exec(Cmd::new("setenforce").arg(arg))?;
    if !out.ok() {
        bail!("`setenforce {arg}` failed, so nothing changed: {}", out.error_text());
    }
    Ok(())
}

fn write_config(ctx: &CseCtx, text: &str) -> Result<()> {
    let mode = std::fs::metadata(ctx.sys.path(SELINUX_CONFIG)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
    ctx.sys.write_file(SELINUX_CONFIG, text.as_bytes(), mode)
}

fn config_change(before: &str, after: &str) -> String {
    let line = |t: &str| selinux_line(t).map_or("no SELINUX= line".to_owned(), |r| t[r].to_owned());
    format!("{SELINUX_CONFIG}: {} (was {})", line(after), line(before))
}

/// Makes SELinux's mode `wanted`, or (None) puts back what lgp changed. A recorded
/// running mode from another boot is dropped first ([`drop_stale_mode`]), as both ways
/// would otherwise take it for the mode SELinux ran in before lgp.
fn selinux(ctx: &mut CseCtx, st: &mut MacState, wanted: Option<bool>) -> Result<()> {
    let text = match ctx.sys.read_opt(SELINUX_CONFIG)? {
        None => None,
        Some(bytes) => match String::from_utf8(bytes) {
            Ok(t) => Some(t),
            Err(_) => {
                if wanted.is_some() || st.selinux.is_some() || st.selinux_mode.is_some() {
                    ctx.warnings.push(format!("{SELINUX_CONFIG} is not UTF-8 text, so lgp leaves SELinux as it is"));
                }
                return Ok(());
            }
        },
    };
    let marked = text.as_deref().is_some_and(|t| lines(t).any(|(_, l)| l.starts_with(SELINUX_MARK)));
    if wanted.is_none() && st.selinux.is_none() && st.selinux_mode.is_none() && !marked {
        return Ok(());
    }
    let running = selinux_running(ctx.sys)?;
    let boot = boot_id(ctx.sys);
    let Some(text) = text else {
        if wanted.is_some() {
            ctx.warnings.push(if running.is_none() { SELINUX_DISABLED.to_owned() } else { format!("{SELINUX_CONFIG} does not exist; nothing changed") });
            return Ok(());
        }
        if st.selinux.take().is_some() {
            ctx.warnings.push(format!("{SELINUX_CONFIG} is gone, so lgp has no SELINUX= line to put back; SELinux goes back to the mode it ran in"));
        }
        drop_stale_mode(st, boot.as_deref(), running, None);
        revert_running(ctx, st, running, None)?;
        st.selinux_line_boot = None;
        forget_mode(st);
        return Ok(());
    };

    let (pristine, ours) = restore_selinux_line(&text, st.selinux.as_ref());
    let changed = !ours;
    let named = selinux_line(&pristine).and_then(|r| line_mode(&pristine[r]));
    drop_stale_mode(st, boot.as_deref(), running, named);
    match (wanted, running) {
        (Some(_), None) => {
            ctx.warnings.push(SELINUX_DISABLED.to_owned());
            Ok(())
        }
        (Some(_), Some(_)) if names_disabled(&pristine) => {
            ctx.warnings.push(SELINUX_DISABLED.to_owned());
            Ok(())
        }
        (Some(w), Some(now)) => selinux_apply(ctx, st, &text, (pristine, changed), (named, now, w), boot),
        (None, _) => selinux_revert(ctx, st, &text, (pristine, changed), named, running),
    }
}

fn refuse_disabled(before: &str, after: &str) -> Result<()> {
    if names_disabled(after) && !names_disabled(before) {
        bail!("refusing to write SELINUX=disabled to {SELINUX_CONFIG}");
    }
    Ok(())
}

/// The policy's mode: the records first, then `setenforce`, then the file. A failed
/// write moves SELinux back only towards enforcing.
/// `restored` is the file with lgp's edit undone, and whether someone changed lgp's line
/// since ([`changed_line`]); `modes` is (the mode the restored line names, the running
/// mode, the wanted mode).
fn selinux_apply(
    ctx: &mut CseCtx,
    st: &mut MacState,
    text: &str,
    restored: (String, bool),
    modes: (Option<bool>, bool, bool),
    boot: Option<String>,
) -> Result<()> {
    let ((pristine, changed), (named, now, w)) = (restored, modes);
    // A line edited by hand since lgp set it is the admin's: undoing lgp's edit then
    // drops only lgp's mark, so a changed file alone does not mean lgp's line is in force.
    let intact = !changed && pristine != text;
    note_line_boot(ctx.sys, st, boot.as_deref(), intact);
    let (new_text, rec) = if named == Some(w) {
        (pristine, None)
    } else {
        let (t, rec) = set_selinux_line(&pristine, w);
        (t, Some(rec))
    };
    refuse_disabled(text, &new_text)?;
    let (file, run) = (new_text != text, now != w);
    if !file && !run {
        // As wanted already; the record follows the file (a mark whose record was lost).
        st.selinux = rec;
        return Ok(());
    }
    let before = st.clone();
    if st.selinux_mode.is_none() {
        if let Some(m) = mode_before_lgp(st, boot.as_deref(), intact, named, now) {
            st.selinux_mode = Some(mode_name(m).to_owned());
            st.selinux_boot = boot;
        }
    }
    if file {
        st.selinux = rec;
    }
    if let Err(e) = checkpoint(ctx, st) {
        *st = before;
        return Err(e);
    }
    if run {
        if let Err(e) = setenforce(ctx.sys, w) {
            *st = before;
            return Err(e);
        }
    }
    if file {
        if let Err(e) = write_config(ctx, &new_text) {
            st.selinux = before.selinux.clone();
            // The running mode goes back only to enforcing, never to permissive.
            if !run || (now && setenforce(ctx.sys, true).is_ok()) {
                st.selinux_mode = before.selinux_mode.clone();
                st.selinux_boot = before.selinux_boot.clone();
            }
            return Err(e);
        }
        let change = if changed { changed_line(ctx, st.selinux.as_ref(), &new_text) } else { config_change(text, &new_text) };
        ctx.changes.push(change);
    }
    if run {
        ctx.changes.push(format!("SELinux mode: {} -> {} (setenforce {})", mode_name(now), mode_name(w), u8::from(w)));
    }
    Ok(())
}

/// Back to what was there before lgp: the running mode first, so a file that cannot be
/// written leaves SELinux in its mode from before lgp, and the records stay for the next
/// refresh to finish.
fn selinux_revert(ctx: &mut CseCtx, st: &mut MacState, text: &str, restored: (String, bool), named: Option<bool>, running: Option<bool>) -> Result<()> {
    let (pristine, changed) = restored;
    let note = changed.then(|| changed_line(ctx, None, &pristine));
    refuse_disabled(text, &pristine)?;
    let intact = !changed && pristine != text;
    if !running_mode_is_the_admins(ctx.sys, st, boot_id(ctx.sys).as_deref(), intact) {
        revert_running(ctx, st, running, named)?;
    }
    if pristine != text {
        if let Err(e) = write_config(ctx, &pristine) {
            ctx.warnings
                .push(format!("cannot put the original SELINUX= line back in {SELINUX_CONFIG} ({e:#}); lgp keeps its record and the next refresh tries again"));
            return Ok(());
        }
        ctx.changes.push(note.unwrap_or_else(|| config_change(text, &pristine)));
    }
    st.selinux = None;
    st.selinux_line_boot = None;
    forget_mode(st);
    Ok(())
}

/// The change line for a `SELINUX=` line edited by hand over lgp's, worded in one place so
/// that apply and revert tell the admin the same thing. With `rec` (lgp set its line over
/// theirs and keeps theirs to put back) nothing of theirs is lost, so it is no warning.
/// Without, their line stays in `after` and lgp gives up its claim to it, which the
/// admin should hear: a warning too.
fn changed_line(ctx: &mut CseCtx, rec: Option<&SelinuxRecord>, after: &str) -> String {
    if let Some(rec) = rec {
        return match &rec.line {
            Some(theirs) => {
                format!("{SELINUX_CONFIG}: {} (was {theirs}, changed by hand since lgp set it; lgp puts that line back when the policy goes)", rec.written)
            }
            None => format!("{SELINUX_CONFIG}: {} (lgp's line was taken out by hand since lgp set it; it goes again when the policy goes)", rec.written),
        };
    }
    ctx.warnings.push(format!("the SELINUX= line of {SELINUX_CONFIG} was changed since lgp set it: that line stays"));
    match selinux_line(after) {
        Some(r) => format!("{SELINUX_CONFIG}: removed lgp's mark above {}, a line changed by hand since lgp set it", &after[r]),
        None => format!("{SELINUX_CONFIG}: removed lgp's mark (its SELINUX= line was taken out by hand since lgp set it)"),
    }
}

/// Whether SELinux's running mode is the admin's to keep at a revert: lgp recorded none in
/// this boot ([`drop_stale_mode`] has run), and the boot started from a `SELINUX=` line that
/// is not lgp's (`intact` false, in a config unchanged since the boot began). lgp then ran no
/// `setenforce` in this boot, and a mode other than the line's is one the admin set. When
/// lgp cannot tell, the revert goes to the mode the line names ([`put_back_mode`]).
fn running_mode_is_the_admins(sys: &Sys, st: &MacState, boot: Option<&str>, intact: bool) -> bool {
    st.selinux_mode.is_none() && boot.is_some() && !intact && config_unchanged_since_boot(sys)
}

/// `setenforce` back to [`put_back_mode`].
fn revert_running(ctx: &mut CseCtx, st: &MacState, running: Option<bool>, named: Option<bool>) -> Result<()> {
    let target = put_back_mode(st, boot_id(ctx.sys).as_deref(), running, named);
    if let (Some(now), Some(t)) = (running, target) {
        if now != t {
            setenforce(ctx.sys, t)?;
            ctx.changes.push(format!("SELinux mode: {} -> {} (setenforce {})", mode_name(now), mode_name(t), u8::from(t)));
        }
    }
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

fn disable_entry(name: &str) -> String {
    format!("{DISABLE_DIR}/{name}")
}

/// Whether apparmor_parser skips the profile ([`DISABLE_DIR`]). It tests the entry with
/// access(R_OK), which follows a symlink as metadata does: a dangling one does not count.
fn profile_disabled(sys: &Sys, name: &str) -> bool {
    std::fs::metadata(sys.path(disable_entry(name))).is_ok()
}

impl LinkId {
    fn of(m: &std::fs::Metadata) -> LinkId {
        LinkId { dev: m.dev(), ino: m.ino(), ctime: m.ctime(), ctime_nsec: m.ctime_nsec() }
    }
}

fn link_id(sys: &Sys, name: &str) -> Option<LinkId> {
    std::fs::symlink_metadata(sys.path(complain_link(name))).ok().map(|m| LinkId::of(&m))
}

/// Whether the force-complain entry of `rec` is the symlink lgp made: the same file
/// ([`LinkId`]), pointing to the profile's file by absolute path. The target must be
/// readable: apparmor_parser checks the entry with access(R_OK), so a dangling link
/// would not count.
fn is_our_link(sys: &Sys, rec: &ComplainLink) -> bool {
    let p = sys.path(complain_link(&rec.name));
    let Ok(m) = std::fs::symlink_metadata(&p) else {
        return false;
    };
    let same = match rec.id {
        Some(id) => id == LinkId::of(&m),
        None => true,
    };
    m.file_type().is_symlink() && same && links_to_profile(sys, &rec.name)
}

fn links_to_profile(sys: &Sys, name: &str) -> bool {
    std::fs::read_link(sys.path(complain_link(name))).is_ok_and(|t| t.as_os_str() == profile_file(name).as_str())
}

fn make_link(sys: &Sys, name: &str) -> Result<()> {
    if sys.dry_run {
        return Ok(());
    }
    let link = sys.path(complain_link(name));
    std::os::unix::fs::symlink(profile_file(name), &link).with_context(|| format!("cannot create {}", link.display()))
}

/// `apparmor_parser -r [-C] <profile>`; a program that cannot be started is a failure like any other.
fn apparmor_parser(sys: &Sys, name: &str, complain: bool) -> CmdOut {
    let flags: &[&str] = if complain { &["-r", "-C"] } else { &["-r"] };
    match sys.exec(Cmd::new("apparmor_parser").args(flags.iter().copied()).arg(profile_file(name))) {
        Ok(out) => out,
        Err(e) => CmdOut { code: -1, stdout: String::new(), stderr: format!("{e:#}") },
    }
}

fn record_mut<'a>(st: &'a mut MacState, name: &str) -> Option<&'a mut ComplainLink> {
    st.complain.iter_mut().find(|r| r.name == name)
}

fn forget(st: &mut MacState, name: &str) {
    st.complain.retain(|r| r.name != name);
}

/// How profiles leave complain mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revert {
    /// Remove lgp's symlink, then `apparmor_parser -r`.
    Reload,
    /// AppArmor is not enabled: no profile is loaded, so removing the symlink is all.
    Unload,
    /// apparmor_parser is missing: nothing changes, the records stay.
    Hold,
}

/// Puts the profiles in `wanted` in complain mode; the others lgp put there leave it
/// first, through [`restore_profiles`]. A disabled profile counts as not wanted, with a
/// warning: apparmor_parser skips it, so complain mode could only be claimed, not made.
fn apparmor(ctx: &mut CseCtx, st: &mut MacState, wanted: &[String]) -> Result<()> {
    if wanted.is_empty() && st.complain.is_empty() {
        return Ok(());
    }
    let mut enabled_profiles = Vec::new();
    for name in wanted {
        if profile_disabled(ctx.sys, name) {
            ctx.warnings.push(format!("AppArmor profile {name} is disabled ({}): not put in complain mode", disable_entry(name)));
        } else {
            enabled_profiles.push(name.clone());
        }
    }
    let wanted = enabled_profiles.as_slice();
    let enabled = ctx.sys.read_string_opt(APPARMOR_ENABLED)?.is_some_and(|v| v.trim() == "Y");
    let how = match (enabled, ctx.sys.have("apparmor_parser")) {
        (false, _) => Revert::Unload,
        (true, true) => Revert::Reload,
        (true, false) => Revert::Hold,
    };
    let mut failed = restore_profiles(ctx, st, wanted, how);
    if !wanted.is_empty() && how != Revert::Reload {
        let why = if enabled { "apparmor_parser is not installed".to_owned() } else { format!("AppArmor is not enabled ({APPARMOR_ENABLED} is not Y)") };
        ctx.warnings.push(format!("{why}, so lgp puts no profile in complain mode"));
    } else {
        for name in wanted {
            if let Err(e) = complain(ctx, st, name) {
                failed.push(format!("{e:#}"));
            }
        }
    }
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

/// One profile into complain mode: the record saved, then the symlink, then the reload.
fn complain(ctx: &mut CseCtx, st: &mut MacState, name: &str) -> Result<()> {
    if !ctx.sys.path(profile_file(name)).is_file() {
        ctx.warnings.push(format!("there is no AppArmor profile {name} in {APPARMOR_DIR}; ignored"));
        return Ok(());
    }
    if std::fs::symlink_metadata(ctx.sys.path(complain_link(name))).is_ok() {
        // lgp's (kept by restore_profiles) or someone else's: in complain mode already,
        // and someone else's is never lgp's to remove.
        return Ok(());
    }
    if !ctx.sys.path(FORCE_COMPLAIN_DIR).is_dir() {
        ctx.warnings.push(format!("{FORCE_COMPLAIN_DIR} does not exist, so {name} stays as it is"));
        return Ok(());
    }
    st.complain.push(ComplainLink { name: name.to_owned(), id: None, reload: false, unrecognised: false });
    if let Err(e) = checkpoint(ctx, st).and_then(|()| make_link(ctx.sys, name)) {
        forget(st, name);
        return Err(e);
    }
    let id = link_id(ctx.sys, name);
    if let Some(r) = record_mut(st, name) {
        r.id = id;
    }
    let out = apparmor_parser(ctx.sys, name, true);
    if !out.ok() {
        // The kernel did not change: the symlink goes, and with it the record.
        if ctx.sys.remove_file(complain_link(name)).is_ok() {
            forget(st, name);
        }
        bail!("`apparmor_parser -r -C {}` failed, so {name} stays as it was: {}", profile_file(name), out.error_text());
    }
    ctx.changes.push(format!("AppArmor profile {name}: complain mode (was the mode its file sets); force-complain symlink, apparmor_parser -r -C"));
    Ok(())
}

/// Takes the profiles lgp put in complain mode, other than `keep`, out of it, as `how`
/// says. Only symlinks recorded as lgp's and still the same file are removed; one
/// removed or replaced by someone else is forgotten, and one still pointing to lgp's
/// target but changed is left alone and named when it is forgotten. The record says a
/// reload is due before the symlink goes, and stays until the reload is done. A disabled
/// profile gets no reload: apparmor_parser would skip it. Returns the errors.
fn restore_profiles(ctx: &mut CseCtx, st: &mut MacState, keep: &[String], how: Revert) -> Vec<String> {
    let mut failed = Vec::new();
    let mut held = Vec::new();
    for rec in st.complain.clone() {
        let name = rec.name.as_str();
        let present = std::fs::symlink_metadata(ctx.sys.path(complain_link(name))).is_ok();
        let kept = keep.iter().any(|k| k == name);
        if rec.unrecognised || (present && !is_our_link(ctx.sys, &rec) && links_to_profile(ctx.sys, name)) {
            // Still lgp's target, but no longer lgp's file: it may be an admin's now, so
            // it stays. The record stays while the profile is wanted (and not disabled), so
            // that the revert, however much later, tells the admin what keeps it in
            // complain mode.
            match (present, kept) {
                (false, _) => forget(st, name),
                (true, true) if !rec.unrecognised => {
                    ctx.warnings.push(format!(
                        "{FORCE_COMPLAIN_DIR}/{name} is no longer recognisably lgp's (it changed since lgp made it): lgp leaves it alone from now on, also when the policy no longer lists {name}"
                    ));
                    if let Some(r) = record_mut(st, name) {
                        r.unrecognised = true;
                        r.reload = false;
                    }
                }
                (true, true) => {}
                (true, false) => {
                    ctx.warnings.push(format!(
                        "{FORCE_COMPLAIN_DIR}/{name} is no longer recognisably lgp's (it changed since lgp made it): it stays, and keeps {name} in complain mode until you remove it"
                    ));
                    forget(st, name);
                }
            }
            continue;
        }
        if (present && !is_our_link(ctx.sys, &rec)) || (!present && !rec.reload) {
            forget(st, name);
            continue;
        }
        if kept {
            match (present, record_mut(st, name)) {
                // Left in complain mode by a failed reload: made again by the apply.
                (false, _) => forget(st, name),
                (true, Some(r)) => r.reload = false,
                (true, None) => {}
            }
            continue;
        }
        if how == Revert::Hold {
            held.push(name.to_owned());
            continue;
        }
        if present {
            if let Some(r) = record_mut(st, name) {
                r.reload = how == Revert::Reload;
            }
            let removed = checkpoint(ctx, st).and_then(|()| ctx.sys.remove_file(complain_link(name)));
            if let Err(e) = removed {
                if let Some(r) = record_mut(st, name) {
                    r.reload = rec.reload;
                }
                failed.push(format!("{e:#}"));
                continue;
            }
        }
        match how {
            Revert::Unload => {
                forget(st, name);
                ctx.changes.push(format!("AppArmor profile {name}: removed lgp's force-complain symlink (AppArmor is not enabled, so no profile is loaded)"));
            }
            Revert::Reload if profile_disabled(ctx.sys, name) => {
                forget(st, name);
                ctx.changes.push(format!(
                    "AppArmor profile {name}: removed lgp's force-complain symlink; the profile is disabled ({}), so apparmor_parser skips it and lgp ran no reload",
                    disable_entry(name)
                ));
            }
            Revert::Reload if !ctx.sys.path(profile_file(name)).is_file() => {
                forget(st, name);
                ctx.warnings.push(format!(
                    "AppArmor profile {name}: lgp removed its force-complain symlink, but {} is gone, so the kernel keeps {name} in complain mode until it is reloaded or the computer restarts",
                    profile_file(name)
                ));
            }
            Revert::Reload => {
                let out = apparmor_parser(ctx.sys, name, false);
                if out.ok() {
                    forget(st, name);
                    ctx.changes.push(format!(
                        "AppArmor profile {name}: the mode its file sets (was complain); removed lgp's force-complain symlink, apparmor_parser -r"
                    ));
                    continue;
                }
                // The kernel still has it in complain mode: the symlink back, so the record
                // and the boot agree; if that fails too, the reload stays due.
                let back = match make_link(ctx.sys, name) {
                    Ok(()) => {
                        let id = link_id(ctx.sys, name);
                        if let Some(r) = record_mut(st, name) {
                            r.reload = false;
                            r.id = id;
                        }
                        String::new()
                    }
                    Err(e) => format!(" (and its symlink could not be put back: {e:#}; the next refresh reloads it again)"),
                };
                failed.push(format!("`apparmor_parser -r {}` failed, so {name} stays in complain mode{back}: {}", profile_file(name), out.error_text()));
            }
            Revert::Hold => {}
        }
    }
    if !held.is_empty() {
        ctx.warnings.push(format!(
            "apparmor_parser is not installed, so {} stay in complain mode with lgp's force-complain symlinks; the next refresh tries again",
            held.join(", ")
        ));
    }
    failed
}

#[cfg(test)]
mod tests;
