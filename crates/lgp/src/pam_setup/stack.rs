//! lgp's lines in the PAM stacks no tool adds them to: SUSE's service files and
//! Arch's system-login and system-auth. Each block of lgp's lines follows a marker
//! comment, so `lgp leave` takes out exactly what `lgp join` put in; [`find`] is the
//! one check of whether they are there, for join, the daemon's refresh and leave.
//!
//! Why not SUSE's common-session: it links to common-session-pc, which pam-config
//! writes. At its next run (`pam-config -a ...`) pam-config drops the lines of a
//! module it does not know and every `include`, and merges a second line of a module
//! it knows into the first: lgp's pam_env options end up on SUSE's own pam_env line
//! (so it would skip /etc/environment), and on Tumbleweed even lines in
//! postlogin-session-pc move to common-session-pc. A common-session that is a file
//! of its own, not the link, turns pam-config off for it: pam-config then fails at
//! every run ("is no symlink to common-session-pc"). In a service file pam-config
//! (`--service`) edits only its own lines, so lgp's lines there stay.

use crate::distro::Family;
use crate::sys::Sys;
use crate::units;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

const ETC: &str = "/etc/pam.d";

/// Where SUSE (Tumbleweed, Leap 16) ships its PAM files; a file of the same name
/// in /etc/pam.d is used instead.
const VENDOR_DIRS: [&str; 2] = ["/usr/lib/pam.d", "/usr/etc/pam.d"];

const HOOK_MARKER: &str = "# lgp: user policy, environment, logon and logoff scripts (added by lgp join, removed by lgp leave)";
const SSSD_MARKER: &str = "# lgp: SSSD logons and home directories (added by lgp join, removed by lgp leave)";

/// Arch's SSSD lines, as authselect's sssd profile has them on RHEL. pam_sss comes
/// first in auth and account, before any line that jumps (`success=1`), so no jump
/// changes target. pam_sss answers "user unknown" for a local user, also when SSSD
/// is not running, which `sufficient` and `user_unknown=ignore` pass over; any
/// other account answer for a domain user (SSSD cannot decide, GPO logon rights
/// refuse) is a refusal. `-`: a missing pam_sss.so (sssd removed) is skipped.
const ARCH_SSSD_AUTH: &str = "-auth      sufficient                  pam_sss.so           forward_pass";
const ARCH_SSSD_ACCOUNT: &str = "-account   [default=bad success=ok user_unknown=ignore] pam_sss.so";
const ARCH_MKHOMEDIR: &str = "session    optional                    pam_mkhomedir.so     umask=0077";
const ARCH_SSSD_SESSION: &str = "-session   optional                    pam_sss.so";

/// Which of lgp's lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// pam_env for the Environment policy and the `lgp pam` hook ([`units::PAM_ENV_LINE`], [`units::PAM_LINE`]).
    Hook,
    /// pam_sss and pam_mkhomedir (Arch: no tool adds them).
    Sssd,
}

#[derive(Debug, Clone, Copy)]
enum At {
    /// Before the first line of this type.
    BeforeFirst(&'static str),
    /// After the last line of this type.
    AfterLast(&'static str),
}

struct Block {
    lines: &'static [&'static str],
    at: At,
}

impl Kind {
    fn marker(self) -> &'static str {
        match self {
            Kind::Hook => HOOK_MARKER,
            Kind::Sssd => SSSD_MARKER,
        }
    }

    fn blocks(self) -> Vec<Block> {
        match self {
            // Last in the session stack: after pam_systemd, which sets the
            // XDG_SESSION_ID `lgp pam` records.
            Kind::Hook => vec![Block { lines: &[units::PAM_ENV_LINE, units::PAM_LINE], at: At::AfterLast("session") }],
            Kind::Sssd => vec![
                Block { lines: &[ARCH_SSSD_AUTH], at: At::BeforeFirst("auth") },
                Block { lines: &[ARCH_SSSD_ACCOUNT], at: At::BeforeFirst("account") },
                Block { lines: &[ARCH_MKHOMEDIR, ARCH_SSSD_SESSION], at: At::AfterLast("session") },
            ],
        }
    }

    /// Whether an active line does what lgp's lines of this kind do, whoever wrote it.
    fn does(self, words: &[&str]) -> bool {
        match self {
            Kind::Hook => {
                let envfile = units::PAM_ENV_LINE.split_whitespace().last().unwrap_or_default();
                (words.contains(&"pam_exec.so") && words.iter().any(|w| w.ends_with("/lgp"))) || (words.contains(&"pam_env.so") && words.contains(&envfile))
            }
            Kind::Sssd => words.contains(&"pam_sss.so"),
        }
    }
}

fn active(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#')
}

/// The PAM type of an active line (`auth`, `session`, ...), without the `-` prefix.
fn pam_type(line: &str) -> Option<&str> {
    line.split_whitespace().next().map(|w| w.trim_start_matches('-'))
}

/// lgp's marked lines of `kind` in `lines`: which lines are lgp's (markers
/// included), each block found as the words of its lines, and the first active
/// line outside them that does what lgp's lines do (added by hand).
struct Scan<'a> {
    mine: Vec<bool>,
    blocks: Vec<Vec<Vec<&'a str>>>,
    by_hand: Option<String>,
}

fn scan<'a>(lines: &[&'a str], kind: Kind) -> Scan<'a> {
    let allowed: Vec<Vec<&str>> = kind.blocks().iter().flat_map(|b| b.lines.iter().map(|l| l.split_whitespace().collect())).collect();
    let mut mine = vec![false; lines.len()];
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() != kind.marker() {
            i += 1;
            continue;
        }
        mine[i] = true;
        let mut block: Vec<Vec<&str>> = Vec::new();
        i += 1;
        while let Some(l) = lines.get(i) {
            let words: Vec<&str> = l.split_whitespace().collect();
            if !allowed.iter().any(|a| *a == words) || block.contains(&words) {
                break;
            }
            mine[i] = true;
            block.push(words);
            i += 1;
        }
        blocks.push(block);
    }
    let by_hand =
        lines.iter().zip(&mine).find(|(l, m)| !**m && active(l) && kind.does(&l.split_whitespace().collect::<Vec<_>>())).map(|(l, _)| l.trim().to_owned());
    Scan { mine, blocks, by_hand }
}

/// Whether lgp's lines of a kind are in a PAM file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// lgp's marked lines, as join writes them.
    Present,
    /// lgp's marker, but its lines are not as join writes them (moved, removed,
    /// reordered), or there is a second copy.
    Changed,
    /// Not lgp's marked lines, but a line that does the same (an administrator's).
    ByHand(String),
    Missing,
}

/// The check of lgp's lines in a PAM file, for join, the daemon's refresh and leave.
pub fn find(text: &str, kind: Kind) -> Found {
    let lines: Vec<&str> = text.lines().collect();
    let s = scan(&lines, kind);
    if s.blocks.is_empty() {
        return s.by_hand.map_or(Found::Missing, Found::ByHand);
    }
    let expected = kind.blocks();
    let same =
        |found: &Vec<Vec<&str>>, b: &Block| found.len() == b.lines.len() && found.iter().zip(b.lines).all(|(w, l)| w.iter().copied().eq(l.split_whitespace()));
    let intact = s.by_hand.is_none() && s.blocks.len() == expected.len() && expected.iter().all(|b| s.blocks.iter().any(|f| same(f, b)));
    if intact {
        Found::Present
    } else {
        Found::Changed
    }
}

/// `text` with lgp's lines of `kind`; None when it has no line of the type a block
/// goes with (a file without a session stack).
pub fn with_lines(text: &str, kind: Kind) -> Option<String> {
    kind.blocks().iter().try_fold(text.to_owned(), |t, b| insert(&t, kind.marker(), b))
}

fn insert(text: &str, marker: &str, b: &Block) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let of = |l: &str, ty: &str| active(l) && pam_type(l) == Some(ty);
    let block: String = std::iter::once(marker).chain(b.lines.iter().copied()).map(|l| format!("{l}\n")).collect();
    match b.at {
        At::BeforeFirst(ty) => {
            let i = lines.iter().position(|l| of(l, ty))?;
            Some(format!("{}{block}{}", lines[..i].concat(), lines[i..].concat()))
        }
        At::AfterLast(ty) => {
            let i = lines.iter().rposition(|l| of(l, ty))?;
            let (head, tail) = (lines[..=i].concat(), lines[i + 1..].concat());
            // A last line without a newline: the block brings one before it and
            // none after, which `without_lines` undoes.
            Some(if head.ends_with('\n') { format!("{head}{block}{tail}") } else { format!("{head}\n{}", block.trim_end_matches('\n')) })
        }
    }
}

/// `text` without lgp's marked lines, of every kind (the lines that follow a
/// marker and are lgp's); None if it has none. Undoes [`with_lines`] byte for byte.
pub fn without_lines(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut mine = vec![false; lines.len()];
    for kind in [Kind::Hook, Kind::Sssd] {
        for (m, s) in mine.iter_mut().zip(scan(&lines, kind).mine) {
            *m |= s;
        }
    }
    if !mine.contains(&true) {
        return None;
    }
    let mut out: String = lines.iter().zip(&mine).filter(|(_, m)| !**m).map(|(l, _)| *l).collect();
    if mine.last() == Some(&true) && !text.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    Some(out)
}

/// A file lgp adds lines of `kind` to, as it is now.
struct Target {
    /// Always in /etc/pam.d.
    path: String,
    kind: Kind,
    text: String,
    /// The vendor file `text` comes from, when /etc/pam.d has no file of this name.
    vendor: Option<String>,
    mode: u32,
}

fn mode_of(sys: &Sys, path: &str) -> u32 {
    std::fs::metadata(sys.path(path)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644)
}

fn vendor_file(sys: &Sys, name: &str) -> Result<Option<(String, String)>> {
    for d in VENDOR_DIRS {
        let p = format!("{d}/{name}");
        if let Some(t) = sys.read_string_opt(&p)? {
            return Ok(Some((p, t)));
        }
    }
    Ok(None)
}

/// The PAM file `name` as PAM reads it: /etc/pam.d's (its link followed), else the vendor's.
fn read_effective(sys: &Sys, name: &str) -> Result<Option<String>> {
    match sys.read_string_opt(format!("{ETC}/{name}"))? {
        Some(t) => Ok(Some(t)),
        None => Ok(vendor_file(sys, name)?.map(|(_, t)| t)),
    }
}

/// `name` as a [`Target`]; None when there is no such file, or /etc/pam.d's is a
/// link (another tool's file: lgp does not write through it).
fn target(sys: &Sys, name: &str, kind: Kind) -> Result<Option<Target>> {
    let path = format!("{ETC}/{name}");
    match std::fs::symlink_metadata(sys.path(&path)) {
        Ok(m) if m.file_type().is_symlink() => Ok(None),
        Ok(_) => Ok(sys.read_string_opt(&path)?.map(|text| Target { mode: mode_of(sys, &path), path, kind, text, vendor: None })),
        Err(_) => Ok(vendor_file(sys, name)?.map(|(v, text)| Target { mode: mode_of(sys, &v), path, kind, text, vendor: Some(v) })),
    }
}

/// Arch: system-login holds the session stack of every logon (login, sshd and the
/// display managers include it through system-local-login or system-remote-login);
/// pam_sss and pam_mkhomedir go in system-auth, which system-login includes.
fn arch_targets(sys: &Sys) -> Result<Vec<Target>> {
    Ok([target(sys, "system-login", Kind::Hook)?, target(sys, "system-auth", Kind::Sssd)?].into_iter().flatten().collect())
}

/// Whether a PAM file's session stack includes (or substacks) common-session.
fn includes_common_session(text: &str) -> bool {
    text.lines().filter(|l| active(l)).any(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        w.len() >= 3 && pam_type(l) == Some("session") && matches!(w[1], "include" | "substack") && w[2] == "common-session"
    })
}

/// Services whose session stack includes common-session on SUSE but which are
/// shadow's account tools, not logons: `lgp pam` there would apply user policy and
/// start logon scripts when a user changes their password or shell.
const ACCOUNT_TOOLS: &[&str] =
    &["chage", "chfn", "chpasswd", "chsh", "groupadd", "groupdel", "groupmod", "newusers", "passwd", "shadow", "useradd", "userdel", "usermod"];

/// SUSE: every service whose session stack includes common-session (login, remote,
/// sshd, the display managers), except shadow's account tools and those `lgp pam`
/// does nothing for (su, cron, ...); pam-config's common-* and postlogin-* files are
/// never written (see the module's comment). A service with only a vendor file gets
/// an /etc/pam.d copy.
fn suse_targets(sys: &Sys) -> Result<Vec<Target>> {
    let mut names = BTreeSet::new();
    for d in std::iter::once(ETC).chain(VENDOR_DIRS) {
        let Ok(entries) = std::fs::read_dir(sys.path(d)) else { continue };
        names.extend(entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()));
    }
    let service = |n: &str| {
        !n.contains('.')
            && !n.starts_with("common-")
            && !n.starts_with("postlogin-")
            && n != "other"
            && !ACCOUNT_TOOLS.contains(&n)
            && !crate::pam::SKIP_SERVICES.contains(&n)
    };
    let mut out = Vec::new();
    for name in names.iter().filter(|n| service(n)) {
        if let Some(t) = target(sys, name, Kind::Hook)?.filter(|t| includes_common_session(&t.text)) {
            out.push(t);
        }
    }
    Ok(out)
}

/// The files the service files include: lgp's hook there, added by hand, runs for
/// every service already, so no service file gets lgp's.
fn shared_files(family: Family) -> &'static [&'static str] {
    match family {
        Family::Suse => {
            &["common-session", "common-session-pc", "common-session-nonlogin", "common-session-nonlogin-pc", "postlogin-session", "postlogin-session-pc"]
        }
        Family::Arch => &["system-auth", "system-local-login", "system-remote-login"],
        _ => &[],
    }
}

/// A PAM file lgp added lines to, as join's record keeps it for leave.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Edited {
    pub path: String,
    /// The vendor file's text, when lgp made the /etc/pam.d file from it: leave
    /// deletes the file if, without lgp's lines, it still is that text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copied: Option<String>,
}

/// What [`apply`] did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Every file with lgp's lines (for join's record).
    pub edited: Vec<Edited>,
    pub changes: Vec<String>,
    pub warnings: Vec<String>,
}

/// Puts lgp's lines where they are missing: at join (`recorded` empty) and at the
/// daemon's start (`recorded` is join's record), which puts back lines that went
/// missing, adds them to a service installed since, and brings an /etc/pam.d copy
/// of a vendor file up to the vendor's new version. A file with lgp's lines changed,
/// or with lines that do what lgp's do added by hand, is left as it is with a
/// warning: never a second copy. `record` gets the files before the first write.
pub fn apply(sys: &Sys, family: Family, recorded: &[Edited], record: &mut dyn FnMut(&[Edited]) -> Result<()>) -> Result<Outcome> {
    let mut out = Outcome { edited: recorded.to_vec(), ..Default::default() };
    let targets = match family {
        Family::Suse => suse_targets(sys)?,
        Family::Arch => arch_targets(sys)?,
        _ => return Ok(out),
    };
    let mut shared_hook = None;
    for name in shared_files(family) {
        if let Some(Found::ByHand(l)) = read_effective(sys, name)?.map(|t| find(&t, Kind::Hook)) {
            shared_hook = Some(format!("{ETC}/{name}"));
            out.warnings.push(format!("{ETC}/{name} already has `{l}` (not lgp's): lgp adds its session lines to no other file"));
            break;
        }
    }
    let mut writes = Vec::new();
    for t in targets {
        if t.kind == Kind::Hook && shared_hook.is_some() {
            continue;
        }
        let known = out.edited.iter().position(|e| e.path == t.path);
        match find(&t.text, t.kind) {
            Found::Present => {
                if known.is_none() {
                    // lgp's marked lines from a join whose record was lost: a copy of
                    // the vendor's file is one when only lgp's lines differ.
                    let name = t.path.trim_start_matches(ETC).trim_start_matches('/');
                    let vendor = vendor_file(sys, name)?.map(|(_, v)| v);
                    let copied = vendor.filter(|v| without_lines(&t.text).as_ref() == Some(v));
                    out.edited.push(Edited { path: t.path.clone(), copied });
                }
                let copied = known.and_then(|i| out.edited[i].copied.clone());
                if let (Some(old), None) = (copied, &t.vendor) {
                    if let Some(new) = resynced(sys, &t, &old)? {
                        out.changes.push(format!("updated {} from {}, which changed since lgp copied it", t.path, new.0));
                        writes.push((t.path.clone(), new.2, t.mode));
                        if let Some(i) = known {
                            out.edited[i].copied = Some(new.1);
                        }
                    }
                }
            }
            Found::Changed => out.warnings.push(format!("lgp's lines in {} were changed since lgp join: left as they are", t.path)),
            Found::ByHand(l) => out.warnings.push(format!("{} already has `{l}` (not lgp's): left as it is", t.path)),
            Found::Missing => {
                let Some(new) = with_lines(&t.text, t.kind) else {
                    out.warnings.push(format!("{} has no lines lgp's can follow: left as it is", t.path));
                    continue;
                };
                let copied = t.vendor.as_ref().map(|_| t.text.clone());
                match known {
                    Some(i) => {
                        out.warnings.push(format!("lgp's lines were missing from {}: put back", t.path));
                        out.changes.push(format!("put lgp's lines back in {}", t.path));
                        if copied.is_some() {
                            out.edited[i].copied = copied;
                        }
                    }
                    None => {
                        let from = t.vendor.as_ref().map(|v| format!(" (a copy of {v})")).unwrap_or_default();
                        out.changes.push(format!("added lgp's lines to {}{from}", t.path));
                        out.edited.push(Edited { path: t.path.clone(), copied });
                    }
                }
                writes.push((t.path, new, t.mode));
            }
        }
    }
    if !writes.is_empty() {
        record(&out.edited)?;
        for (path, text, mode) in writes {
            sys.write_file(&path, text.as_bytes(), mode)?;
        }
    }
    Ok(out)
}

/// An /etc/pam.d copy lgp made of a vendor file (`old`, the vendor's text then),
/// made again from the vendor's file when that changed and the copy did not (but
/// for lgp's lines): the vendor path, its text and the new copy.
fn resynced(sys: &Sys, t: &Target, old: &str) -> Result<Option<(String, String, String)>> {
    let name = t.path.trim_start_matches(ETC).trim_start_matches('/');
    let Some((vendor, now)) = vendor_file(sys, name)? else { return Ok(None) };
    let rest = without_lines(&t.text).unwrap_or_else(|| t.text.clone());
    if now == old || rest != old {
        return Ok(None);
    }
    Ok(with_lines(&now, t.kind).map(|copy| (vendor, now, copy)))
}

/// Takes lgp's lines out of the files [`apply`] edited; a copy of a vendor file goes
/// when nothing else in it changed. What cannot be done is a warning.
pub fn restore(sys: &Sys, edited: &[Edited], warnings: &mut Vec<String>) {
    for e in edited {
        if let Err(err) = restore_file(sys, e, warnings) {
            warnings.push(format!("{} still has lgp's lines: {err:#}", e.path));
        }
    }
}

fn restore_file(sys: &Sys, e: &Edited, warnings: &mut Vec<String>) -> Result<()> {
    let Some(text) = sys.read_string_opt(&e.path)? else { return Ok(()) };
    let rest = without_lines(&text);
    let left = rest.as_deref().unwrap_or(&text);
    if e.copied.as_deref() == Some(left) {
        return sys.remove_file(&e.path);
    }
    if let Some(r) = &rest {
        sys.write_file(&e.path, r.as_bytes(), mode_of(sys, &e.path))?;
    }
    if e.copied.is_some() {
        warnings.push(format!("kept {}: it was changed since lgp join copied it from the vendor's file (lgp's lines are out)", e.path));
    }
    if let Found::ByHand(l) = find(left, Kind::Hook) {
        warnings.push(format!("{} still has `{l}`, which lgp did not add: remove it if lgp is gone", e.path));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
