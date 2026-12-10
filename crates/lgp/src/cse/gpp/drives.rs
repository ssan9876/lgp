//! Drive Maps preferences (User Configuration > Preferences > Windows Settings >
//! Drive Maps): `User/Preferences/Drives/Drives.xml`, one `<Drive>` per mapping.
//! GPMC has no computer-scope Drive Maps, so lgp reads only the user's file.
//!
//! **Connecting.** At the user's logon the PAM session hook (`lgp pam`, root,
//! session phase) runs the user refresh, and this CSE mounts each share with
//! `mount.cifs` and the user's own Kerberos ticket: `sec=krb5,cruid=<uid>` (the
//! kernel's upcall finds the ticket through `KRB5CCNAME`, set on the mount),
//! `uid`/`gid` of the user, files `0600` and folders `0700`, `vers=3` (SMB 3.0 or
//! later), `nosuid,nodev`. The mount point is `/media/<user>/<name>`, where the
//! name is the drive's label, else its letter, else the share name; lgp creates
//! it owned by the user (`/media` and `/media/<user>` must be root's) and never
//! mounts over a folder that is not empty or over a mount it did not make. A link
//! in the home folder, `~/<name>` (`~/H`, `~/Home Drive`), points to it, unless the
//! item hides the drive ("Hide this drive"). The link is made with `symlinkat`
//! in the home folder opened with `O_NOFOLLOW`: an existing `~/<name>` that is
//! not lgp's link is left as it is, with a warning.
//!
//! Without a ticket (an SSH logon with a key, for example) the drive is not
//! connected: the item is skipped with that reason in the user's result. A user
//! refresh that is not a logon (`lgp update --user`) does not connect drives
//! either; a drive already connected stays.
//!
//! **Disconnecting.** lgp writes what it mounted to `/run/lgp/drives/<user>.json`;
//! when the user's last session closes (logind, the PAM hook again) it unmounts
//! those and removes the empty mount points. The link stays, like a disconnected
//! drive letter on Windows, and points to the share again at the next logon.
//! Removing the item (removePolicy) or a Delete item unmounts the drive and
//! removes the link.
//!
//! **Actions.** Create leaves a connected drive as it is; Update and Replace
//! reconnect it when its share changed. Delete disconnects the drive of that
//! label or letter.
//!
//! **Credentials.** A password in the GPO (`cpassword`) is ignored with a warning
//! (MS14-025: anyone can decrypt it); a user name without a password warns too.
//! Both connect with the user's own ticket.
//!
//! **Paths** are `\\server\share[\folder...]` after GPP variables
//! (`%LogonUser%`...); a server must be a host name or an IPv4 address, and
//! commas, line breaks and `..` are refused anywhere in the path: mount.cifs
//! passes the path to the kernel inside its comma-separated option string.

use super::{process, variables, Handler, PrefItem};
use crate::cse::{Cse, CseCtx, Outcome, UserInfo};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

/// Mount points: `/media/<user>/<name>`.
pub const MEDIA_DIR: &str = "/media";
/// What lgp mounted, per user (cleared at boot, like the mounts).
pub const RUNTIME_DIR: &str = "/run/lgp/drives";
const FILE: &str = "Drives/Drives.xml";

/// What a drive item set up.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// `/media/<user>/<name>`.
    #[serde(default)]
    pub mountpoint: String,
    /// The link lgp made in the home folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

/// User Configuration > Preferences > Drive Maps.
pub struct DriveMaps;

impl Cse for DriveMaps {
    fn id(&self) -> &'static str {
        "gpp-drives"
    }
    fn name(&self) -> &'static str {
        "Drive Maps"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let Some(user) = ctx.user.cloned() else {
            return Ok(Outcome::NotApplicable("no user".into()));
        };
        process(ctx, Scope::User, FILE, &mut Drives { user })
    }
}

struct Drives {
    user: UserInfo,
}

impl Drives {
    fn mountpoint(&self, name: &str) -> String {
        format!("{MEDIA_DIR}/{}/{name}", self.user.name)
    }

    fn link(&self, name: &str) -> String {
        format!("{}/{name}", self.user.home.trim_end_matches('/'))
    }
}

impl Handler for Drives {
    type Record = Record;

    fn kind(&self, _item: &Item) -> String {
        "Drive map".into()
    }

    fn same_target(&self, ctx: &CseCtx, pi: &PrefItem, record: &Record) -> bool {
        let path = variables(ctx).expand(pi.item.prop("path")).ok();
        record.mountpoint.is_empty() || drive_name(&pi.item, path.as_deref()).is_none_or(|n| self.mountpoint(&n) == record.mountpoint)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        if let Err(why) = check_user_name(&self.user.name) {
            return Ok(Some(why));
        }
        let path = variables(ctx).expand(item.prop("path"));
        let Some(name) = drive_name(item, path.as_deref().ok()) else {
            return Ok(Some("the drive has no label, letter or share name to name its folder".into()));
        };
        let mountpoint = self.mountpoint(&name);
        if item.action == Action::Delete {
            // The drive of that name, and every drive lgp connected with that letter.
            let letter = drive_letter(item).unwrap_or_default();
            let mut points = vec![mountpoint];
            points.extend(load_runtime(ctx.sys, &self.user.name).into_iter().filter(|(_, m)| !letter.is_empty() && m.letter == letter).map(|(p, _)| p));
            points.sort();
            points.dedup();
            for p in points {
                disconnect(ctx, &self.user.name, &p, None)?;
                for link in links_to(ctx.sys, &self.user.home, &p) {
                    if remove_link(ctx.sys, &link, &p)? {
                        ctx.changes.push(format!("removed {link}"));
                    }
                }
            }
            *record = Record::default();
            return Ok(None);
        }
        let label = format!("Drive map {:?} (GPO {})", item.name, pi.gpo_name);
        if !item.prop("cpassword").is_empty() {
            ctx.warnings.push(format!(
                "{label}: the password in the GPO is ignored (MS14-025: anyone can read it); the share is connected with the user's own Kerberos ticket"
            ));
        } else if !item.prop("userName").trim().is_empty() {
            ctx.warnings.push(format!(
                "{label}: \"Connect as\" {:?} has no password; the share is connected with the user's own Kerberos ticket",
                item.prop("userName").trim()
            ));
        }
        let path = match path {
            Ok(p) => p,
            Err(v) => return Ok(Some(format!("the path uses %{v}%, which lgp does not know"))),
        };
        let unc = match Unc::parse(&path) {
            Ok(u) => u,
            Err(e) => return Ok(Some(format!("{path:?} is not a share lgp can connect: {e}"))),
        };
        record.mountpoint = mountpoint.clone();
        let sys = ctx.sys;
        let ours = load_runtime(sys, &self.user.name).contains_key(&mountpoint);
        let remount = match mounted(sys, &mountpoint) {
            None => false,
            Some(_) if !ours => return Ok(Some(format!("{mountpoint} is a mount point lgp did not make; left as it is"))),
            Some(m) if m.fstype == "cifs" && (same_share(&m.source, &unc.device()) || item.action == Action::Create) => {
                // Connected already (this session).
                self.ensure_link(ctx, &name, &mountpoint, item, record, &label)?;
                return Ok(None);
            }
            Some(_) => true,
        };
        let Some(logon) = ctx.target.logon.clone() else {
            return Ok(Some("not connected: lgp connects drives when the user logs on".into()));
        };
        if !has_ticket(sys, &self.user, logon.ccache.as_deref()) {
            return Ok(Some(format!(
                "not connected: {} has no Kerberos ticket (an SSH logon with a key, for example); a logon with a password connects the drive",
                self.user.name
            )));
        }
        if remount {
            unmount(sys, &self.user.name, &mountpoint, false)?;
            ctx.changes.push(format!("disconnected {mountpoint} (the share changed)"));
        }
        if let Err(why) = prepare_mountpoint(sys, &self.user, &mountpoint)? {
            return Ok(Some(why));
        }
        mount(sys, &self.user, &unc, &mountpoint, logon.ccache.as_deref(), drive_letter(item))?;
        ctx.changes.push(format!("connected {} at {mountpoint}", unc.display()));
        self.ensure_link(ctx, &name, &mountpoint, item, record, &label)?;
        Ok(None)
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &Record) -> Result<Option<String>> {
        if !record.mountpoint.is_empty() {
            disconnect(ctx, &self.user.name, &record.mountpoint, record.link.as_deref())?;
        }
        Ok(None)
    }
}

impl Drives {
    /// The `~/<name>` link (or its removal when the item hides the drive).
    fn ensure_link(&self, ctx: &mut CseCtx, name: &str, mountpoint: &str, item: &Item, record: &mut Record, label: &str) -> Result<()> {
        if item.prop("thisDrive").trim().eq_ignore_ascii_case("HIDE") {
            if let Some(old) = record.link.take() {
                if remove_link(ctx.sys, &old, mountpoint)? {
                    ctx.changes.push(format!("removed {old} (the drive is hidden)"));
                }
            }
            return Ok(());
        }
        let link = self.link(name);
        match make_link(ctx.sys, &link, mountpoint)? {
            Link::Ours => {}
            Link::Created => ctx.changes.push(format!("linked {link} to {mountpoint}")),
            Link::Foreign(why) => {
                ctx.warnings.push(format!("{label}: no link in the home folder: {why}; left as it is"));
                return Ok(());
            }
        }
        record.link = Some(link);
        Ok(())
    }
}

/// The folder name of a drive: its label, else its letter (when the item uses a
/// fixed letter), else the share name from the (expanded) path.
pub fn drive_name(item: &Item, path: Option<&str>) -> Option<String> {
    let share = path.and_then(|p| Unc::parse(p).ok()).map(|u| u.share);
    [Some(item.prop("label").to_owned()), drive_letter(item), share].into_iter().flatten().find_map(|n| folder_name(&n))
}

/// The item's fixed drive letter (not "first available, starting at").
fn drive_letter(item: &Item) -> Option<String> {
    let letter = item.prop("letter").trim();
    (item.prop("useLetter").trim() != "0" && letter.len() == 1 && letter.chars().all(|c| c.is_ascii_alphabetic())).then(|| letter.to_ascii_uppercase())
}

/// A name usable as one path component: no slashes or control characters, no
/// leading dot, at most 64 characters.
fn folder_name(s: &str) -> Option<String> {
    let t: String = s.chars().map(|c| if c == '/' || c == '\\' || c.is_control() { '_' } else { c }).collect();
    let t: String = t.trim().trim_start_matches('.').trim().chars().take(64).collect();
    let t = t.trim_end().to_owned();
    (!t.is_empty()).then_some(t)
}

fn check_user_name(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() || name.starts_with('.') || name.contains('/') || name.chars().any(char::is_control) {
        return Err(format!("the user name {name:?} cannot be a folder name under {MEDIA_DIR}"));
    }
    Ok(())
}

/// A share: `\\server\share[\folder...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unc {
    pub server: String,
    pub share: String,
    pub folders: Vec<String>,
}

impl Unc {
    pub fn parse(path: &str) -> std::result::Result<Unc, String> {
        let p = path.trim();
        if p.chars().any(char::is_control) {
            return Err("it contains a line break or another control character".into());
        }
        if p.contains(',') {
            return Err("it contains a comma".into());
        }
        let rest = p.strip_prefix("\\\\").ok_or("it is not a UNC path (\\\\server\\share)")?;
        let rest = rest.strip_suffix('\\').unwrap_or(rest);
        let mut parts = rest.split('\\');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        let folders: Vec<String> = parts.map(str::to_owned).collect();
        let host_ok = !server.is_empty()
            && server.len() <= 253
            && server.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && !server.starts_with(['.', '-'])
            && !server.contains("..");
        if !host_ok {
            return Err(format!("{server:?} is not a host name"));
        }
        let bad = |c: char| "\"/\\[]:|<>+=;,?*".contains(c);
        if share.is_empty() || share.len() > 80 || share == "." || share == ".." || share.chars().any(bad) {
            return Err(format!("{share:?} is not a share name"));
        }
        for f in &folders {
            if f.is_empty() || f == "." || f == ".." || f.chars().any(|c| "/<>:\"|?*".contains(c)) {
                return Err(format!("{f:?} is not a folder name"));
            }
        }
        Ok(Unc { server: server.to_owned(), share: share.to_owned(), folders })
    }

    /// What mount.cifs takes: `//server/share/folder`.
    pub fn device(&self) -> String {
        let mut s = format!("//{}/{}", self.server, self.share);
        for f in &self.folders {
            s.push('/');
            s.push_str(f);
        }
        s
    }

    pub fn display(&self) -> String {
        self.device().replace('/', "\\")
    }
}

fn same_share(mounted: &str, device: &str) -> bool {
    let norm = |s: &str| s.replace('\\', "/").trim_end_matches('/').to_ascii_lowercase();
    norm(mounted) == norm(device)
}

/// The mount options: the user's ticket, ids and private modes. Only numbers and
/// fixed words: nothing from the GPO goes into the option string.
pub fn mount_options(user: &UserInfo) -> String {
    format!("sec=krb5,cruid={uid},uid={uid},gid={gid},file_mode=0600,dir_mode=0700,vers=3,nosuid,nodev", uid = user.uid, gid = user.gid)
}

pub fn mount_cmd(sys: &Sys, user: &UserInfo, unc: &Unc, mountpoint: &str, ccache: Option<&str>) -> Cmd {
    let mut cmd = Cmd::new("mount.cifs").args([unc.device(), sys.path(mountpoint).display().to_string(), "-o".into(), mount_options(user)]).timeout_secs(30);
    if let Some(cc) = ccache {
        cmd = cmd.env("KRB5CCNAME", cc);
    }
    cmd
}

fn mount(sys: &Sys, user: &UserInfo, unc: &Unc, mountpoint: &str, ccache: Option<&str>, letter: Option<String>) -> Result<()> {
    if !sys.have("mount.cifs") {
        bail!("mount.cifs is not installed (package cifs-utils)");
    }
    let out = sys.exec(mount_cmd(sys, user, unc, mountpoint, ccache))?;
    if !out.ok() {
        if !sys.dry_run {
            let _ = std::fs::remove_dir(sys.path(mountpoint));
        }
        bail!("cannot connect {}: {}", unc.display(), out.error_text());
    }
    let mut runtime = load_runtime(sys, &user.name);
    runtime.insert(mountpoint.to_owned(), Mounted { device: unc.device(), letter: letter.unwrap_or_default() });
    save_runtime(sys, &user.name, &runtime)
}

/// Whether the user has a Kerberos ticket (in `ccache`, or their default cache).
/// `klist` runs with the user's ids through setpriv, which opens no PAM session.
fn has_ticket(sys: &Sys, user: &UserInfo, ccache: Option<&str>) -> bool {
    if !sys.have("klist") || !sys.have("setpriv") {
        // Let the mount tell.
        return true;
    }
    let mut cmd = Cmd::new("setpriv")
        .args([format!("--reuid={}", user.uid), format!("--regid={}", user.gid), "--clear-groups".into(), "klist".into(), "-s".into()])
        .timeout_secs(15);
    if let Some(cc) = ccache {
        cmd = cmd.env("KRB5CCNAME", cc);
    }
    sys.query(cmd).is_ok_and(|o| o.ok())
}

/// The uid that must own `/media` and `/media/<user>`: root, or in a test root the
/// test's own user.
fn root_uid(sys: &Sys) -> u32 {
    if sys.is_real_root() {
        0
    } else {
        // SAFETY: geteuid cannot fail.
        unsafe { libc::geteuid() }
    }
}

/// Creates the mount point owned by the user, under root-owned folders, and
/// checks that it is an empty folder. `Ok(Err(why))`: refused.
fn prepare_mountpoint(sys: &Sys, user: &UserInfo, mountpoint: &str) -> Result<std::result::Result<(), String>> {
    if sys.dry_run {
        return Ok(Ok(()));
    }
    let root = root_uid(sys);
    for dir in [MEDIA_DIR.to_owned(), format!("{MEDIA_DIR}/{}", user.name)] {
        let p = sys.path(&dir);
        if std::fs::symlink_metadata(&p).is_err() {
            std::fs::DirBuilder::new().mode(0o755).create(&p).with_context(|| format!("cannot create {}", p.display()))?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
        }
        let m = std::fs::symlink_metadata(&p).with_context(|| format!("cannot read {}", p.display()))?;
        if !m.file_type().is_dir() || m.uid() != root || m.mode() & 0o022 != 0 {
            return Ok(Err(format!("{dir} must be a folder owned by root that only root can write to; the drive is not connected")));
        }
    }
    let p = sys.path(mountpoint);
    match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o700).create(&p).with_context(|| format!("cannot create {}", p.display()))?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
            if sys.is_real_root() {
                std::os::unix::fs::lchown(&p, Some(user.uid), Some(user.gid)).with_context(|| format!("cannot give {} to {}", p.display(), user.name))?;
            }
        }
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", p.display())),
        Ok(m) if m.file_type().is_dir() => {
            if std::fs::read_dir(&p)?.next().is_some() {
                return Ok(Err(format!("{mountpoint} is not empty; lgp never mounts over files")));
            }
        }
        Ok(_) => return Ok(Err(format!("{mountpoint} exists and is not a folder"))),
    }
    Ok(Ok(()))
}

/// Unmounts a drive lgp mounted and removes its empty mount point. `lazy`:
/// detach it if it is busy (at logoff, processes left from the session).
fn unmount(sys: &Sys, user: &str, mountpoint: &str, lazy: bool) -> Result<()> {
    let real = sys.path(mountpoint).display().to_string();
    let out = sys.exec(Cmd::new("umount").arg(&real).timeout_secs(30))?;
    if !out.ok() {
        let detached = lazy && sys.exec(Cmd::new("umount").args(["-l", &real]).timeout_secs(30)).is_ok_and(|o| o.ok());
        if !detached {
            bail!("cannot disconnect {mountpoint}: {}", out.error_text());
        }
    }
    forget(sys, user, mountpoint)
}

fn forget(sys: &Sys, user: &str, mountpoint: &str) -> Result<()> {
    let mut runtime = load_runtime(sys, user);
    if runtime.remove(mountpoint).is_some() {
        save_runtime(sys, user, &runtime)?;
    }
    if !sys.dry_run {
        // Only an empty folder goes.
        let _ = std::fs::remove_dir(sys.path(mountpoint));
    }
    Ok(())
}

/// Disconnects the drive at `mountpoint` if lgp mounted it, and removes `link`
/// if it is lgp's link to it.
fn disconnect(ctx: &mut CseCtx, user: &str, mountpoint: &str, link: Option<&str>) -> Result<()> {
    let sys = ctx.sys;
    let ours = load_runtime(sys, user).contains_key(mountpoint);
    if ours && mounted(sys, mountpoint).is_some_and(|m| m.fstype == "cifs") {
        unmount(sys, user, mountpoint, false)?;
        ctx.changes.push(format!("disconnected {mountpoint}"));
    } else if ours {
        forget(sys, user, mountpoint)?;
    }
    if let Some(link) = link {
        if remove_link(sys, link, mountpoint)? {
            ctx.changes.push(format!("removed {link}"));
        }
    }
    Ok(())
}

/// At logoff (PAM close_session): when this was the user's last session,
/// disconnects every drive lgp connected for them. Errors are logged; a logoff
/// is never held up.
pub fn logoff(sys: &Sys, user: &UserInfo, closing_session: Option<&str>) {
    let mounts = load_runtime(sys, &user.name);
    if mounts.is_empty() {
        return;
    }
    let others = other_sessions(sys, &user.name, closing_session);
    if others > 0 {
        log::info!("{}: {others} other session(s) still open; mapped drives stay connected", user.name);
        return;
    }
    for (mountpoint, Mounted { device, .. }) in mounts {
        let result = if mounted(sys, &mountpoint).is_some_and(|m| m.fstype == "cifs") {
            unmount(sys, &user.name, &mountpoint, true)
        } else {
            forget(sys, &user.name, &mountpoint)
        };
        match result {
            Ok(()) => log::info!("{}: disconnected {device} from {mountpoint}", user.name),
            Err(e) => log::warn!("{}: {e:#}", user.name),
        }
    }
}

/// The user's other open logon sessions (logind), not counting `closing`, the
/// user manager's own session, background sessions or sessions closing.
fn other_sessions(sys: &Sys, user: &str, closing: Option<&str>) -> usize {
    if !sys.have("loginctl") {
        return 0;
    }
    let Ok(out) = sys.query(Cmd::new("loginctl").args(["show-user", user, "--property=Sessions", "--value"]).timeout_secs(10)) else { return 0 };
    if !out.ok() {
        // logind knows no session of the user.
        return 0;
    }
    out.stdout
        .split_whitespace()
        .filter(|id| Some(*id) != closing)
        .filter(|id| {
            let Ok(o) = sys.query(Cmd::new("loginctl").args(["show-session", id, "--property=Class", "--property=State"]).timeout_secs(10)) else {
                return false;
            };
            let prop = |k: &str| o.stdout.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").trim().to_owned();
            o.ok() && prop("Class").starts_with("user") && prop("State") != "closing"
        })
        .count()
}

/// A mount from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub fstype: String,
    pub source: String,
}

/// What is mounted at `mountpoint` (the topmost mount), if anything.
pub fn mounted(sys: &Sys, mountpoint: &str) -> Option<Mount> {
    let text = sys.read_string_opt("/proc/self/mountinfo").ok().flatten()?;
    let want = mountpoint.trim_end_matches('/');
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let point = unescape_mount(left.split(' ').nth(4)?);
            let mut r = right.split(' ');
            let fstype = r.next()?.to_owned();
            let source = unescape_mount(r.next().unwrap_or(""));
            (point == want).then_some(Mount { fstype, source })
        })
        .next_back()
}

/// `\040` and friends in mountinfo.
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn runtime_file(user: &str) -> String {
    let safe: String = user.chars().map(|c| if c.is_ascii_alphanumeric() || "._-@".contains(c) { c } else { '_' }).collect();
    format!("{RUNTIME_DIR}/{safe}.json")
}

/// A drive lgp connected (since boot).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mounted {
    /// `//server/share/folder`.
    pub device: String,
    /// The item's drive letter, for Delete items.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub letter: String,
}

/// Mount point -> drive, for what lgp mounted for `user` since boot.
pub fn load_runtime(sys: &Sys, user: &str) -> BTreeMap<String, Mounted> {
    sys.read_opt(runtime_file(user)).ok().flatten().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_runtime(sys: &Sys, user: &str, mounts: &BTreeMap<String, Mounted>) -> Result<()> {
    if mounts.is_empty() {
        return sys.remove_file(runtime_file(user));
    }
    sys.write_file(runtime_file(user), &serde_json::to_vec_pretty(mounts)?, 0o600)
}

enum Link {
    Ours,
    Created,
    Foreign(String),
}

/// Opens `dir` without following a symbolic link at its last component.
fn open_dir(sys: &Sys, dir: &str) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(sys.path(dir))
}

fn split_link(link: &str) -> Result<(&str, CString)> {
    let (dir, name) = link.rsplit_once('/').context("a link path has a folder")?;
    Ok((if dir.is_empty() { "/" } else { dir }, CString::new(name)?))
}

/// The target of `name` in the open folder: `Ok(None)` when it does not exist,
/// `Err(EINVAL)` when it is not a symbolic link.
fn read_link_at(dir: &std::fs::File, name: &CString) -> std::io::Result<Option<String>> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: valid fd, NUL-terminated name, buffer of the given length.
    let n = unsafe { libc::readlinkat(dir.as_raw_fd(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::NotFound { Ok(None) } else { Err(e) };
    }
    buf.truncate(n as usize);
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// Makes `link` a symbolic link to `target`, without following anything that
/// is already there.
fn make_link(sys: &Sys, link: &str, target: &str) -> Result<Link> {
    let (dir, name) = split_link(link)?;
    let d = match open_dir(sys, dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Link::Foreign(format!("{dir} does not exist"))),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) || e.raw_os_error() == Some(libc::ENOTDIR) => {
            return Ok(Link::Foreign(format!("{dir} is a symbolic link or not a folder")));
        }
        Err(e) => return Err(e).with_context(|| format!("cannot open {dir}")),
    };
    match read_link_at(&d, &name) {
        Ok(Some(t)) if t == target => return Ok(Link::Ours),
        Ok(Some(t)) => return Ok(Link::Foreign(format!("{link} already exists (a link to {t})"))),
        Ok(None) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(Link::Foreign(format!("{link} already exists"))),
        Err(e) => return Err(e).with_context(|| format!("cannot read {link}")),
    }
    if sys.dry_run {
        return Ok(Link::Created);
    }
    let t = CString::new(target)?;
    // SAFETY: valid fd and NUL-terminated strings. symlinkat never follows `name`.
    if unsafe { libc::symlinkat(t.as_ptr(), d.as_raw_fd(), name.as_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            return Ok(Link::Foreign(format!("{link} already exists")));
        }
        return Err(e).with_context(|| format!("cannot create {link}"));
    }
    Ok(Link::Created)
}

/// The symbolic links directly in `home` that point to `target`.
fn links_to(sys: &Sys, home: &str, target: &str) -> Vec<String> {
    let home = home.trim_end_matches('/');
    let Ok(entries) = std::fs::read_dir(sys.path(home)) else { return Vec::new() };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_symlink()))
        .filter(|e| std::fs::read_link(e.path()).is_ok_and(|t| t.as_os_str() == target))
        .map(|e| format!("{home}/{}", e.file_name().to_string_lossy()))
        .collect()
}

/// Removes `link` if it is a symbolic link to `target`. Returns whether it did.
fn remove_link(sys: &Sys, link: &str, target: &str) -> Result<bool> {
    let (dir, name) = split_link(link)?;
    let Ok(d) = open_dir(sys, dir) else { return Ok(false) };
    if !matches!(read_link_at(&d, &name), Ok(Some(t)) if t == target) {
        return Ok(false);
    }
    if sys.dry_run {
        return Ok(true);
    }
    // SAFETY: valid fd and NUL-terminated name; unlinkat removes the link itself.
    if unsafe { libc::unlinkat(d.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("cannot remove {link}"));
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
