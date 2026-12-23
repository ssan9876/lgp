//! Files preferences (Preferences > Windows Settings > Files):
//! `<Machine|User>/Preferences/Files/Files.xml`. CSE
//! `{7150F9BF-48AD-4DA4-A49C-29EF4A8369BA}`, GPMC tool extension
//! `{3BAE7E51-E3F4-41D0-853D-9BB9FD47605F}`.
//!
//! **Source** (`fromPath`): a network path, `\\server\share\dir\file` or with a
//! wildcard in the file name (`\\server\share\dir\*.conf`, the target is then a
//! folder). It is fetched with `smbclient` and the computer's Kerberos ticket,
//! like SYSVOL; a path on the domain's name (`\\corp.example.com\NETLOGON`) is
//! read from the domain controller lgp uses. Local sources are refused (root
//! would copy any local file to wherever the GPO says).
//!
//! **Target** (`targetPath`): accepted only when, after variable expansion
//! ([`super::vars`]), it is an absolute Linux path; otherwise the item is
//! skipped with a warning. The path rules of [`super::fsops`] apply.
//!
//! **Actions**: Create copies a file that is not there yet; Replace copies it
//! (the file's owner and mode are kept); Update copies it when it is not there
//! and otherwise only sets the attributes; Delete deletes the target (a
//! wildcard in its name deletes every matching file, not folders). Missing
//! folders are created. "Read-only" removes every write bit (new files are
//! 0644, 0444 read-only); "Archive" and "Hidden" have no Linux counterpart and
//! are ignored; "Suppress errors on individual file actions" turns errors on
//! single files of a wildcard set into warnings.
//!
//! **Removing the item** ("Remove this item when it is no longer applied")
//! deletes the files it created and the folders it created for them (if
//! empty), restores a file it replaced from lgp's backup (content, mode and
//! owner) and restores a mode it changed. In User Configuration every file
//! operation runs as the user.

use super::fsops::{has_wildcard, may_have_changed, other_links, refused, remove_made_dirs, skip_refusals, split, wildcard_match, Fs, Kind, MadeDir, MAX_FILE};
use super::vars::ScopeVars;
use super::{process, Handler, PrefItem};
use crate::config::Config;
use crate::cse::{Cse, CseCtx, Outcome};
use crate::state::{create_backup, State};
use crate::state_paths::gpp_backup;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

pub const FILE: &str = "Files/Files.xml";
/// Where a source is downloaded to (emptied before and after each item).
pub const DOWNLOAD_DIR: &str = "/var/cache/lgp/gpp-files";

/// A file a removePolicy item wrote, and what was there before.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    pub path: String,
    /// The file was not there: removing the item deletes it.
    #[serde(default)]
    pub created: bool,
    /// lgp's copy of the file the item replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    /// The mode before (replaced, or only its mode changed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<(u32, u32)>,
    /// The folder it is in (device, inode) when lgp wrote it (a file lgp
    /// created: when lgp last wrote it there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<(u64, u64)>,
}

/// What a File or Shortcut item changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    /// The item's target, expanded, when it applied.
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub files: Vec<Written>,
    /// Folders created for them, in the order made (a folder made again by a
    /// later refresh keeps its first place); removal goes deepest first.
    #[serde(default)]
    pub dirs: Vec<String>,
}

impl FileRecord {
    /// Records folders made for the files, each once (a folder removed and made
    /// again by a later refresh is the same entry).
    fn add_dirs(&mut self, made: Vec<String>) {
        for d in made {
            if !self.dirs.contains(&d) {
                self.dirs.push(d);
            }
        }
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: how many times [`held_backups`] ran.
    static HELD_BUILT_FOR_TESTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The backup names the records of [`FileRecord`]s hold (Files and Shortcuts,
/// the computer's and every user's), as the state had them when the run
/// began. A name stays taken while a record names it, even when its file has
/// gone. A backup made later in the run is in the folder until its record
/// goes, so it is taken by being there.
///
/// Every record is judged the same way, by its JSON: every string under a
/// `backup` key, at any depth, is taken, whether or not the record reads as
/// [`FileRecord`]s. A record in a newer lgp's shape keeps its names, also one
/// kept in a field this version does not know; at worst a name that was free
/// is taken. The JSON itself is always there: a state file that does not parse
/// fails the whole refresh before any extension runs ([`State::load`]).
fn held_backups(state: &State) -> BTreeSet<String> {
    use super::shortcuts::{Shortcuts, ShortcutsUser};
    #[cfg(test)]
    HELD_BUILT_FOR_TESTS.with(|n| n.set(n.get() + 1));
    let ours = [Files.id(), FilesUser.id(), Shortcuts.id(), ShortcutsUser.id()];
    let mut held = BTreeSet::new();
    // A user's records are kept under `<cse id>:<user>`.
    for (_, value) in state.cse.iter().filter(|(k, _)| ours.contains(&k.split(':').next().unwrap_or(k))) {
        backups_in(value, &mut held);
    }
    held
}

/// The names [`held_backups`] finds, read once per run, at its first backup:
/// a run writes its own records to the state only when it ends, so they are
/// the names held when it began.
#[derive(Default)]
pub(crate) struct HeldBackups(Option<BTreeSet<String>>);

impl HeldBackups {
    fn get(&mut self, state: &State) -> &BTreeSet<String> {
        self.0.get_or_insert_with(|| held_backups(state))
    }
}

/// Adds every string under a `backup` key in `value`, at any depth, to `held`.
fn backups_in(value: &serde_json::Value, held: &mut BTreeSet<String>) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                if let (true, Value::String(name)) = (key == "backup", v) {
                    held.insert(name.clone());
                }
                backups_in(v, held);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| backups_in(v, held)),
        _ => {}
    }
}

/// Saves `content`, the original of `path`, in a new file (0600) at the first
/// of its [`gpp_backup`] names that [`create_backup`] finds free, skipping
/// every name in `held` (what records held when the run began, [`HeldBackups`]).
fn save_backup(sys: &Sys, held: &BTreeSet<String>, path: &str, content: &[u8]) -> Result<String> {
    let first = gpp_backup(path, 0)?;
    // Every name after the first has the same base, which `gpp_backup` took.
    let names = std::iter::once(first).chain((1..).map_while(|i| gpp_backup(path, i).ok()));
    create_backup(sys, path, names, |n| held.contains(n), content, 0o600)?.with_context(|| format!("no free name for a backup of {path}"))
}

/// Drops the backups of a record that will never be reverted (the item has no removePolicy).
pub(crate) fn forget(ctx: &mut CseCtx, record: &mut FileRecord) {
    for w in record.files.drain(..) {
        if let Some(b) = w.backup {
            let _ = ctx.sys.remove_file(b);
        }
    }
    record.dirs.clear();
}

/// The mode a file gets: without write bits when read-only, with the owner's
/// write bit back when it no longer is.
fn mode_for(mode: u32, read_only: bool) -> u32 {
    if read_only {
        mode & !0o222
    } else if mode & 0o222 == 0 {
        mode | 0o200
    } else {
        mode
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: runs once in [`put_file`] after it looked at the file and before
    /// it changes it (something else changes the file or folder meanwhile).
    static BEFORE_CHANGE_FOR_TESTS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Tests: runs once in [`put_file`] right after it wrote a new file
    /// (something else changes the folder before lgp records it).
    static AFTER_WRITE_FOR_TESTS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Passes on the result of the change [`put_file`] recorded from
/// `record.files[pushed..]`. A change that was refused or failed before the
/// file operations changed anything was never made, so its record (and
/// backup) is dropped: removing the item must not undo what lgp did not do.
/// An error after the first change keeps the record, since a write may have
/// stopped partway and removing the item cleans up after it.
fn unrecord_unchanged<T>(sys: &Sys, record: &mut FileRecord, pushed: usize, r: Result<T>) -> Result<T> {
    if r.as_ref().is_err_and(|e| !may_have_changed(e)) {
        for w in record.files.drain(pushed..) {
            if let Some(b) = w.backup {
                let _ = sys.remove_file(b);
            }
        }
    }
    r
}

/// Makes `path` hold `content` (or, with `None`, only sets its mode), and,
/// with `track`, records what was there and the folders it made (also when
/// the write fails). `new_mode` is for a new file. `Ok(Some(why))`: refused
/// by a path rule. A change the file operations refuse or fail before making
/// ([`super::fsops::may_have_changed`]) leaves no record. `held`: the run's
/// [`HeldBackups`], one for every call in the run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn put_file(
    ctx: &mut CseCtx,
    fs: &Fs,
    path: &str,
    content: Option<&[u8]>,
    read_only: bool,
    new_mode: u32,
    record: &mut FileRecord,
    track: bool,
    held: &mut HeldBackups,
) -> Result<Option<String>> {
    let resolved = fs.resolve(path)?;
    if let Some(why) = refused(&resolved, false) {
        return Ok(Some(why));
    }
    let current = match fs.meta(&resolved)? {
        None => None,
        Some(m) if m.kind == Kind::File && content.is_none() => Some((Vec::new(), m)),
        Some(m) if m.kind == Kind::File && m.size > MAX_FILE => {
            return Ok(Some(format!("{resolved} is larger than {} MiB: lgp does not replace (and back up) a file that large", MAX_FILE >> 20)))
        }
        // Read as the scope's user, never more than MAX_FILE.
        Some(m) if m.kind == Kind::File => fs.read(&resolved, MAX_FILE)?,
        Some(_) => return Ok(Some(format!("{resolved} exists and is not a regular file; it is left as it is"))),
    };
    let known = record.files.iter().any(|w| w.path == resolved);
    // What this call records starts here (see `unrecord_unchanged`).
    let pushed = record.files.len();
    #[cfg(test)]
    if let Some(f) = BEFORE_CHANGE_FOR_TESTS.with(|h| h.borrow_mut().take()) {
        f();
    }
    match (content, current) {
        (Some(bytes), Some((old, meta))) => {
            let mode = mode_for(meta.mode, read_only);
            if old == bytes && meta.mode == mode {
                return Ok(None);
            }
            if track && !known {
                let dir = fs.dir_id(split(&resolved)?.0)?;
                let backup = save_backup(ctx.sys, held.get(ctx.state), &resolved, &old)?;
                record.files.push(Written {
                    path: resolved.clone(),
                    created: false,
                    backup: Some(backup),
                    mode: Some(meta.mode),
                    owner: Some((meta.uid, meta.gid)),
                    dir,
                });
            }
            let owner = if fs.user.is_none() { Some((meta.uid, meta.gid)) } else { None };
            let mut made = Vec::new();
            let r = fs.write(&resolved, bytes, mode, owner, &mut made);
            if track {
                record.add_dirs(made);
            }
            unrecord_unchanged(ctx.sys, record, pushed, r)?;
            ctx.changes.push(format!("replaced {resolved}"));
        }
        (Some(bytes), None) => {
            if track && !known {
                record.files.push(Written { path: resolved.clone(), created: true, ..Default::default() });
            }
            let mut made = Vec::new();
            let r = fs.write(&resolved, bytes, mode_for(new_mode, read_only), None, &mut made);
            #[cfg(test)]
            if let Some(f) = AFTER_WRITE_FOR_TESTS.with(|h| h.borrow_mut().take()) {
                f();
            }
            // The folders it made are recorded whatever the outcome: removing the item deletes them.
            if track {
                record.add_dirs(made);
            }
            let dir = unrecord_unchanged(ctx.sys, record, pushed, r)?;
            // The file was not there and lgp just wrote it, so the folder it
            // wrote through is the one to check at removal, also when the folder
            // was removed and made again since an earlier write. Taken from the
            // write, not the path walked again: a folder swapped in meanwhile
            // must not pass for it. A dry run gives none, and a recorded one stays.
            if let (true, Some(dir)) = (track, dir) {
                if let Some(w) = record.files.iter_mut().find(|w| w.path == resolved && w.created) {
                    w.dir = Some(dir);
                }
            }
            ctx.changes.push(format!("wrote {resolved}"));
        }
        (None, Some((_, meta))) => {
            let mode = mode_for(meta.mode, read_only);
            if mode != meta.mode {
                if track && !known {
                    let dir = fs.dir_id(split(&resolved)?.0)?;
                    record.files.push(Written { path: resolved.clone(), created: false, backup: None, mode: Some(meta.mode), owner: None, dir });
                }
                unrecord_unchanged(ctx.sys, record, pushed, fs.chmod(&resolved, mode))?;
                ctx.changes.push(format!("set the mode of {resolved} to {mode:o}"));
            }
        }
        (None, None) => {}
    }
    Ok(None)
}

/// Undoes what [`put_file`] recorded, newest first.
pub(crate) fn revert_files(ctx: &mut CseCtx, fs: &Fs, record: &FileRecord) -> Result<Option<String>> {
    for w in record.files.iter().rev() {
        if let Some(why) = refused(&w.path, true) {
            return Ok(Some(why));
        }
        // The folder lgp wrote in was removed or replaced (by another folder, or
        // a link that now leads elsewhere): the file went with it. Never follow
        // the new path to delete or restore there.
        let now = fs.dir_id(split(&w.path)?.0)?;
        if now.is_none() || w.dir.is_some_and(|d| Some(d) != now) {
            ctx.warnings.push(format!("{}: the folder lgp wrote it in is gone or was replaced; the file went with it, nothing to undo", w.path));
            if let Some(b) = &w.backup {
                ctx.sys.remove_file(b)?;
            }
            continue;
        }
        if w.created {
            match fs.meta(&w.path)? {
                Some(m) if m.kind != Kind::Dir => {
                    fs.unlink(&w.path)?;
                    ctx.changes.push(format!("removed {}", w.path));
                }
                _ => {}
            }
        } else if let Some(b) = &w.backup {
            match ctx.sys.read_opt(b)? {
                Some(bytes) => {
                    let owner = w.owner.filter(|_| fs.user.is_none());
                    fs.write(&w.path, &bytes, w.mode.unwrap_or(0o644), owner, &mut Vec::new())?;
                    ctx.sys.remove_file(b)?;
                    ctx.changes.push(format!("restored the original {}", w.path));
                }
                None => log::warn!("the backup of {} is missing; the file is left as it is", w.path),
            }
        } else if let Some(mode) = w.mode {
            if fs.meta(&w.path)?.is_some_and(|m| m.kind == Kind::File) {
                match fs.chmod(&w.path, mode) {
                    Ok(()) => ctx.changes.push(format!("set the mode of {} back to {mode:o}", w.path)),
                    // Refused at every refresh while the link is there: the mode
                    // stays, and the undo goes on with the rest so the record clears.
                    Err(e) if other_links(&e) => ctx.warnings.push(format!("{e}; its mode is not set back to {mode:o}")),
                    Err(e) => return Err(e),
                }
            }
        }
    }
    remove_made_dirs(fs, &record.dirs, |d, what| {
        if what == MadeDir::Removed {
            ctx.changes.push(format!("removed {d}"));
        }
    })?;
    Ok(None)
}

/// A source: `\\server\share\dir\name-or-mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unc {
    pub server: String,
    pub share: String,
    /// Folders below the share, `\`-separated (may be empty).
    pub dir: String,
    pub mask: String,
}

impl Unc {
    pub fn parse(s: &str) -> Result<Unc, String> {
        let t = s.trim();
        if !(t.starts_with("\\\\") || t.starts_with("//")) {
            return Err(format!("fromPath {} is not a network path (\\\\server\\share\\...): lgp copies files from SMB shares only", super::vars::quote(t)));
        }
        let parts: Vec<&str> = t.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        if parts.len() < 3 {
            return Err(format!("fromPath {} names no file on a share", super::vars::quote(t)));
        }
        for p in &parts {
            if p.chars().any(|c| c.is_control() || c == '"' || c == ';') || *p == "." || *p == ".." {
                return Err(format!("fromPath {} has an unusual component {p:?}", super::vars::quote(t)));
            }
        }
        if parts[..parts.len() - 1].iter().any(|p| has_wildcard(p)) {
            return Err(format!("fromPath {}: only the file name may have a wildcard", super::vars::quote(t)));
        }
        Ok(Unc { server: parts[0].to_owned(), share: parts[1].to_owned(), dir: parts[2..parts.len() - 1].join("\\"), mask: parts[parts.len() - 1].to_owned() })
    }
}

/// The server to connect to: a domain-based path goes to the domain
/// controller this refresh reads from (`refresh_dc`: the preferred one of
/// lgp.toml only when it answered), or else the one of the last computer refresh.
fn server_for(sys: &Sys, cfg: &Config, refresh_dc: Option<&str>, server: &str) -> String {
    let netbios_like = !server.contains('.') && cfg.domain.split('.').next().is_some_and(|l| l.eq_ignore_ascii_case(server));
    if server.eq_ignore_ascii_case(&cfg.domain) || netbios_like {
        if let Some(dc) = refresh_dc.map(str::to_owned).or_else(|| crate::rsop::load(sys, "machine").ok().flatten().and_then(|r| r.dc)) {
            return dc;
        }
    }
    server.to_owned()
}

/// Downloads the files `unc` names: `(name, content)`, a domain path from the
/// refresh's domain controller ([`server_for`]), with the computer's Kerberos
/// ticket, in User Configuration too (Windows uses the user's).
// TODO: use the user's ticket in User Configuration once the logon context
// carrying the user's KRB5CCNAME (branch feat/gpp-drives-tasks) is merged.
fn fetch(ctx: &CseCtx, ccache: &mut Option<String>, unc: &Unc) -> Result<Vec<(String, Vec<u8>)>> {
    let sys = ctx.sys;
    let cfg = ctx.cfg.context("the computer is not joined to a domain: no credentials to read a network share")?;
    if ccache.is_none() {
        *ccache = Some(crate::ad::machine_ccache(sys, cfg)?);
    }
    let ccache = ccache.as_deref().unwrap_or_default();
    let local = sys.path(DOWNLOAD_DIR);
    let _ = std::fs::remove_dir_all(&local);
    std::fs::create_dir_all(&local).with_context(|| format!("cannot create {}", local.display()))?;
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o700))?;
    let shown = local.display().to_string();
    if shown.contains(['"', ';']) {
        bail!("refusing unusual path {shown:?}");
    }
    let mut script = format!("prompt OFF; lcd \"{shown}\"; ");
    if !unc.dir.is_empty() {
        script.push_str(&format!("cd \"{}\"; ", unc.dir));
    }
    script.push_str(&format!("mget \"{}\"", unc.mask));
    let server = server_for(sys, cfg, ctx.directory.and_then(|d| d.domain_controller()), &unc.server);
    let timeout = cfg.network_timeout_secs;
    // Kerberos only (no NTLM or guest fallback), and signed, like SYSVOL.
    let out = sys.query(
        Cmd::new("smbclient")
            .arg(format!("//{server}/{}", unc.share))
            .args(crate::ad::sysvol::SMB_SECURITY)
            .args(["-t", &timeout.to_string(), "-c", &script])
            .env("KRB5CCNAME", ccache)
            .timeout_secs(timeout * 6 + 30),
    )?;
    let shown_unc = format!("\\\\{}\\{}\\{}{}{}", unc.server, unc.share, unc.dir, if unc.dir.is_empty() { "" } else { "\\" }, unc.mask);
    let result = (|| {
        if !out.ok() || out.stdout.contains("NT_STATUS_") || out.stderr.contains("NT_STATUS_") {
            bail!("cannot copy {shown_unc} from {server}: {}", out.error_text());
        }
        let mut files = Vec::new();
        for e in std::fs::read_dir(&local)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.file_type().is_ok_and(|t| t.is_file()) {
                files.push((name, std::fs::read(e.path())?));
            }
        }
        files.sort();
        if files.is_empty() {
            bail!("{shown_unc}: no such file on {server}");
        }
        Ok(files)
    })();
    let _ = std::fs::remove_dir_all(&local);
    result
}

struct FilesHandler {
    vars: ScopeVars,
    ccache: Option<String>,
    held: HeldBackups,
}

impl FilesHandler {
    fn new(ctx: &CseCtx, scope: Scope) -> Self {
        FilesHandler { vars: ScopeVars::new(ctx, scope), ccache: None, held: HeldBackups::default() }
    }

    fn target(&self, item: &Item) -> Result<String, String> {
        self.vars.path(item.prop("targetPath")).map_err(|why| format!("targetPath: {why}; skipped"))
    }

    fn delete(&self, ctx: &mut CseCtx, fs: &Fs, target: &str, suppress: bool) -> Result<Option<String>> {
        if let Some(why) = refused(target, true) {
            return Ok(Some(why));
        }
        let (parent, leaf) = split(target)?;
        if has_wildcard(leaf) {
            let parent = fs.resolve(parent)?;
            if fs.meta(&parent)?.map(|m| m.kind) != Some(Kind::Dir) {
                return Ok(None);
            }
            let (mut refusals, mut errors) = (Vec::new(), Vec::new());
            for (name, meta) in fs.list(&parent)? {
                if meta.kind == Kind::Dir || !wildcard_match(leaf, &name) {
                    continue;
                }
                let p = join(&parent, &name);
                if let Some(why) = refused(&p, true) {
                    refusals.push(why);
                    continue;
                }
                match fs.unlink(&p) {
                    Ok(_) => ctx.changes.push(format!("deleted {p}")),
                    Err(e) => match super::fsops::refusal(&e) {
                        Some(why) => refusals.push(why),
                        None => errors.push(format!("{e:#}")),
                    },
                }
            }
            if !errors.is_empty() {
                if !suppress {
                    bail!("{}", errors.join("; "));
                }
                ctx.warnings.extend(errors.into_iter().map(|e| format!("{e} (ignored: errors on individual files are suppressed)")));
            }
            return Ok((!refusals.is_empty()).then(|| refusals.join("; ")));
        }
        let p = fs.resolve_parent(target)?;
        if let Some(why) = refused(&p, true) {
            return Ok(Some(why));
        }
        match fs.meta(&p)? {
            None => Ok(None),
            Some(m) if m.kind == Kind::Dir => Ok(Some(format!("{p} is a folder: a File item does not delete folders"))),
            Some(_) => {
                fs.unlink(&p)?;
                ctx.changes.push(format!("deleted {p}"));
                Ok(None)
            }
        }
    }

    /// Copies one source file to `dest` as the action says.
    fn copy_one(&mut self, ctx: &mut CseCtx, fs: &Fs, pi: &PrefItem, dest: &str, source: Option<&[u8]>, record: &mut FileRecord) -> Result<Option<String>> {
        let item = &pi.item;
        let ro = item.prop_bool("readOnly");
        let resolved = fs.resolve(dest)?;
        if let Some(why) = refused(&resolved, false) {
            return Ok(Some(why));
        }
        let exists = fs.meta(&resolved)?.is_some();
        let content: Option<Vec<u8>> = match (item.action, exists) {
            (Action::Create, true) => return Ok(None),
            (Action::Update, true) => None,
            _ => match source {
                Some(s) => Some(s.to_vec()),
                None => {
                    let unc = Unc::parse(&self.from(item)?).map_err(anyhow::Error::msg)?;
                    let mut files = fetch(ctx, &mut self.ccache, &unc)?;
                    let i = files.iter().position(|(n, _)| n.eq_ignore_ascii_case(&unc.mask)).unwrap_or(0);
                    Some(files.swap_remove(i).1)
                }
            },
        };
        put_file(ctx, fs, &resolved, content.as_deref(), ro, 0o644, record, item.remove_policy, &mut self.held)
    }

    fn from(&self, item: &Item) -> Result<String> {
        let e = self.vars.expand(item.prop("fromPath"), &|_| None).map_err(anyhow::Error::msg)?;
        if let Some(n) = e.unresolved.first() {
            bail!("fromPath: %{n}% is not a variable lgp knows");
        }
        Ok(e.text)
    }
}

impl Handler for FilesHandler {
    type Record = FileRecord;

    fn kind(&self, _item: &Item) -> String {
        "File".into()
    }

    fn same_target(&self, _ctx: &CseCtx, pi: &PrefItem, record: &FileRecord) -> bool {
        record.target.is_empty() || self.target(&pi.item).is_ok_and(|t| t == record.target)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut FileRecord) -> Result<Option<String>> {
        let item = &pi.item;
        if !item.remove_policy {
            forget(ctx, record);
        }
        let target = match self.target(item) {
            Ok(t) => t,
            Err(why) => return Ok(Some(why)),
        };
        record.target = target.clone();
        let fs = self.vars.fs(ctx.sys);
        if item.action == Action::Delete {
            return skip_refusals(self.delete(ctx, &fs, &target, item.prop_bool("suppress")));
        }
        let from = match self.from(item) {
            Ok(f) => f,
            Err(e) => return Ok(Some(format!("{e:#}; skipped"))),
        };
        let unc = match Unc::parse(&from) {
            Ok(u) => u,
            Err(why) => return Ok(Some(format!("{why}; skipped"))),
        };
        if !has_wildcard(&unc.mask) {
            return skip_refusals(self.copy_one(ctx, &fs, pi, &target, None, record));
        }
        // A set of files into the target folder.
        let files = fetch(ctx, &mut self.ccache, &unc)?;
        let suppress = item.prop_bool("suppress");
        let (mut refusals, mut errors) = (Vec::new(), Vec::new());
        for (name, bytes) in files {
            match skip_refusals(self.copy_one(ctx, &fs, pi, &join(&target, &name), Some(&bytes), record)) {
                Ok(None) => {}
                Ok(Some(why)) => refusals.push(why),
                Err(e) => errors.push(format!("{name}: {e:#}")),
            }
        }
        if !errors.is_empty() {
            if !suppress {
                bail!("{}", errors.join("; "));
            }
            ctx.warnings.extend(errors.into_iter().map(|e| format!("{e} (ignored: errors on individual files are suppressed)")));
        }
        Ok((!refusals.is_empty()).then(|| refusals.join("; ")))
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &FileRecord) -> Result<Option<String>> {
        let fs = self.vars.fs(ctx.sys);
        skip_refusals(revert_files(ctx, &fs, record))
    }
}

/// Computer Configuration > Preferences > Windows Settings > Files.
pub struct Files;

impl Cse for Files {
    fn id(&self) -> &'static str {
        "gpp-files"
    }
    fn name(&self) -> &'static str {
        "Files"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut h = FilesHandler::new(ctx, Scope::Machine);
        process(ctx, Scope::Machine, FILE, &mut h)
    }
}

/// User Configuration > Preferences > Windows Settings > Files: as the user.
pub struct FilesUser;

impl Cse for FilesUser {
    fn id(&self) -> &'static str {
        "gpp-files-user"
    }
    fn name(&self) -> &'static str {
        "Files (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        if ctx.user.is_none() {
            return Ok(Outcome::NotApplicable("no user".into()));
        }
        let mut h = FilesHandler::new(ctx, Scope::User);
        process(ctx, Scope::User, FILE, &mut h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::fsops::{Fault, FAULT_FOR_TESTS};
    use crate::cse::gpp::vars::testing::{gpo, jdoe};
    use crate::cse::gpp::{ItemOutcome, Records};
    use crate::cse::testing::Harness;
    use crate::cse::CseStatus;
    /// The folder state_paths keeps to itself, spelled out for the tests.
    const GPP_BACKUP_DIR: &str = "/var/lib/lgp/backup/gpp";
    use std::os::unix::fs::MetadataExt;

    fn file(uid: &str, from: &str, to: &str, action: &str, extra: &str, props: &str) -> String {
        let name = to.rsplit(['\\', '/']).next().unwrap_or(to);
        format!(
            r#"<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="{name}" status="{name}" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {extra}><Properties action="{action}" fromPath="{from}" targetPath="{to}" readOnly="0" archive="1" hidden="0" suppress="0" {props}/></File>"#
        )
    }

    fn files_xml(items: &[String]) -> String {
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Files clsid=\"{{215B2E53-57CE-475c-80FE-9EEC14635851}}\">{}</Files>", items.concat())
    }

    const SRC: &str = r"\\corp.example.com\NETLOGON\apps\app.conf";
    const RP: &str = r#"removePolicy="1""#;

    /// smbclient "downloads" `files` into the download folder.
    fn serve(h: &Harness, files: &[(&str, &str)]) {
        let dl = h.sys.path(DOWNLOAD_DIR);
        let files: Vec<(String, String)> = files.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        h.fake.on_run("smbclient", move || {
            for (n, c) in &files {
                std::fs::write(dl.join(n), c).unwrap();
            }
        });
    }

    fn mode(h: &Harness, p: &str) -> u32 {
        std::fs::metadata(h.sys.path(p)).unwrap().permissions().mode() & 0o7777
    }

    /// The domain controller a refresh reads from, as [`crate::ad::AdSource`] reports it.
    struct ReadFrom(&'static str);

    impl crate::source::Directory for ReadFrom {
        fn domain_controller(&self) -> Option<&str> {
            Some(self.0)
        }
        fn group_dn(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
        fn sid_name(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
    }

    /// A path on the domain name is read from the domain controller the
    /// refresh reads from, not lgp.toml's preferred one, which may be the one
    /// that did not answer (issue #69).
    #[test]
    fn a_domain_path_is_read_from_the_refreshs_domain_controller() {
        let mut h = Harness::new();
        h.cfg.domain_controller = Some("dcb.corp.example.com".into());
        assert_eq!(server_for(&h.sys, &h.cfg, Some("dca.corp.example.com"), "corp.example.com"), "dca.corp.example.com");
        assert_eq!(server_for(&h.sys, &h.cfg, Some("dca.corp.example.com"), "CORP"), "dca.corp.example.com");
        assert_eq!(server_for(&h.sys, &h.cfg, Some("dca.corp.example.com"), "fs01.corp.example.com"), "fs01.corp.example.com");
        assert_eq!(server_for(&h.sys, &h.cfg, None, "corp.example.com"), "corp.example.com", "no refresh saved, no preferred one: the domain name");
    }

    #[test]
    fn copies_from_the_share_with_the_computer_ticket() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "setting=1\n")]);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "%ProgramData%\\acme\\app.conf", "U", RP, "")]));
        let r = h.run_with(&Files, Some(&ReadFrom("dc01.corp.example.com")), None);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/var/lib/acme/app.conf").as_deref(), Some("setting=1\n"));
        assert_eq!(mode(&h, "/var/lib/acme/app.conf"), 0o644);
        let cmds = h.fake.commands();
        assert!(cmds.iter().any(|c| c.starts_with("kinit -k -t /etc/krb5.keytab")), "{cmds:?}");
        let smb = cmds.iter().find(|c| c.starts_with("smbclient")).unwrap();
        assert!(
            smb.starts_with("smbclient //dc01.corp.example.com/NETLOGON --use-kerberos=required --option=client signing=required -t 5 -c prompt OFF; lcd "),
            "{smb}"
        );
        assert!(smb.ends_with("; cd \"apps\"; mget \"app.conf\""), "{smb}");
        assert!(!h.sys.path(DOWNLOAD_DIR).exists(), "download folder cleaned up");

        // Removing the item deletes the file and the folder it created.
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed);
        assert!(h.file("/var/lib/acme/app.conf").is_none());
        assert!(!h.sys.path("/var/lib/acme").exists());
        assert!(h.sys.path("/var/lib").exists());
    }

    #[test]
    fn replace_keeps_a_backup_and_removal_restores_it() {
        let mut h = Harness::new();
        h.put("/etc/app.conf", "original\n");
        std::fs::set_permissions(h.sys.path("/etc/app.conf"), std::fs::Permissions::from_mode(0o640)).unwrap();
        serve(&h, &[("app.conf", "from gpo\n")]);
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &files_xml(&[format!(
                r#"<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="app.conf" image="1" uid="{{1}}" {RP}><Properties action="R" fromPath="{SRC}" targetPath="/etc/app.conf" readOnly="1" archive="0" hidden="1" suppress="0"/></File>"#
            )]),
        );
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/etc/app.conf").as_deref(), Some("from gpo\n"));
        assert_eq!(mode(&h, "/etc/app.conf"), 0o440, "mode kept, write bits removed");
        let st: Records<FileRecord> = h.state.cse_get("gpp-files").unwrap();
        let w = &st.items.values().next().unwrap().record.files[0];
        assert_eq!((w.created, w.mode), (false, Some(0o640)));
        let backup = w.backup.clone().unwrap();
        assert_eq!(h.file(&backup).as_deref(), Some("original\n"));

        // Unchanged on the next refresh (no rewrite, the backup stays the original).
        let r = h.run(&Files);
        assert!(r.changes.is_empty(), "{:?}", r.changes);

        h.gpo_dirs.clear();
        h.run(&Files);
        assert_eq!(h.file("/etc/app.conf").as_deref(), Some("original\n"));
        assert_eq!(mode(&h, "/etc/app.conf"), 0o640);
        assert!(h.file(&backup).is_none());
    }

    #[test]
    fn create_and_update_leave_existing_content() {
        let mut h = Harness::new();
        h.put("/srv/a.conf", "local a\n");
        h.put("/srv/b.conf", "local b\n");
        serve(&h, &[("app.conf", "gpo\n")]);
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &files_xml(&[
                file("1", SRC, "/srv/a.conf", "C", RP, ""),
                format!(
                    r#"<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="b.conf" image="2" uid="{{2}}" {RP}><Properties action="U" fromPath="{SRC}" targetPath="/srv/b.conf" readOnly="1" archive="0" hidden="0" suppress="0"/></File>"#
                ),
                file("3", SRC, "/srv/c.conf", "U", "", ""),
            ]),
        );
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/srv/a.conf").as_deref(), Some("local a\n"));
        assert_eq!(h.file("/srv/b.conf").as_deref(), Some("local b\n"));
        assert_eq!(mode(&h, "/srv/b.conf"), 0o444, "Update sets the attributes only");
        assert_eq!(h.file("/srv/c.conf").as_deref(), Some("gpo\n"));
        assert_eq!(h.fake.commands().iter().filter(|c| c.starts_with("smbclient")).count(), 1, "only the missing file is downloaded");

        h.gpo_dirs.clear();
        h.run(&Files);
        assert_eq!(mode(&h, "/srv/b.conf"), 0o644, "the mode it changed is restored");
        assert_eq!(h.file("/srv/c.conf").as_deref(), Some("gpo\n"), "tattooed");
    }

    #[test]
    fn wildcard_sources_copy_a_set_into_a_folder() {
        let mut h = Harness::new();
        serve(&h, &[("a.conf", "A"), ("b.conf", "B")]);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", r"\\fs01\share\conf\*.conf", "/etc/acme", "R", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/etc/acme/a.conf").as_deref(), Some("A"));
        assert_eq!(h.file("/etc/acme/b.conf").as_deref(), Some("B"));
        assert!(h.fake.commands().iter().any(|c| c.starts_with("smbclient //fs01/share ") && c.ends_with("cd \"conf\"; mget \"*.conf\"")));
        h.gpo_dirs.clear();
        h.run(&Files);
        assert!(!h.sys.path("/etc/acme").exists());
    }

    #[test]
    fn delete_removes_files_and_matching_sets() {
        let mut h = Harness::new();
        h.put("/tmp/old/a.tmp", "a");
        h.put("/tmp/old/b.tmp", "b");
        h.put("/tmp/old/keep.txt", "k");
        h.put("/srv/one.txt", "1");
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", "", "/tmp/old/*.tmp", "D", "", ""), file("2", "", "/srv/one.txt", "D", "", "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.file("/tmp/old/a.tmp").is_none() && h.file("/tmp/old/b.tmp").is_none());
        assert!(h.file("/tmp/old/keep.txt").is_some());
        assert!(h.file("/srv/one.txt").is_none());
        assert!(!h.fake.ran("smbclient"));
    }

    #[test]
    fn path_rules_and_bad_paths_skip_the_item() {
        let mut h = Harness::new();
        h.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\n");
        std::fs::create_dir_all(h.sys.path("/opt")).unwrap();
        std::os::unix::fs::symlink("../etc", h.sys.path("/opt/etc-link")).unwrap();
        serve(&h, &[("app.conf", "x")]);
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &files_xml(&[
                file("1", SRC, "C:\\ProgramData\\app.conf", "R", "", ""),
                file("2", SRC, "%WinDir%\\app.conf", "R", "", ""),
                file("3", SRC, "/etc/passwd", "R", "", ""),
                file("4", SRC, "/opt/etc-link/shadow", "R", "", ""),
                file("5", SRC, "/etc/sudoers.d/evil", "R", "", ""),
                file("6", "C:\\local\\app.conf", "/srv/x", "R", "", ""),
                file("7", "", "/etc/passwd", "D", "", ""),
                file("8", "", "/proc/sys/kernel/x", "D", "", ""),
                file("9", SRC, "/run/x", "R", "", ""),
            ]),
        );
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped), "{:?}", r.items);
        assert_eq!(r.warnings.len(), 9, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("\"app.conf\"") && r.warnings[0].contains("not an absolute Linux path"), "{}", r.warnings[0]);
        assert!(r.warnings[1].contains("%WinDir%"));
        assert!(r.warnings[3].contains("/etc/shadow"), "the link is resolved before the check: {}", r.warnings[3]);
        assert!(r.warnings[5].contains("SMB shares only"));
        assert_eq!(h.file("/etc/passwd").as_deref(), Some("root:x:0:0::/root:/bin/sh\n"));
        assert!(!h.sys.path("/etc/shadow").exists() && !h.sys.path("/etc/sudoers.d").exists());
        assert!(!h.fake.ran("smbclient"), "nothing is downloaded for a refused item");
    }

    /// `%Temp%` is not known in Computer Configuration (as for scheduled
    /// tasks): `/tmp` is anyone's. In User Configuration it is `/tmp`.
    #[test]
    fn temp_is_known_in_user_scope_only() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "x")]);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "%Temp%\\app.conf", "R", "", ""), file("2", "", "%TEMPDIR%\\*.log", "D", "", "")]));
        let r = h.run(&Files);
        assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped), "{:?}", r.items);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("%Temp%") && r.warnings[0].contains("Computer Configuration"), "{}", r.warnings[0]);
        assert!(r.warnings[1].contains("%TEMPDIR%"), "{}", r.warnings[1]);
        assert!(!h.sys.path("/tmp/app.conf").exists());
        assert!(!h.fake.ran("smbclient"), "nothing is downloaded for a skipped item");

        h.gpo_dirs.clear();
        let u = jdoe();
        gpo(&mut h, "U", "User", FILE, &files_xml(&[file("1", SRC, "%Temp%\\app.conf", "R", "", "")]));
        let r = h.run_with(&FilesUser, None, Some(&u));
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?}", r.items);
        assert_eq!(h.file("/tmp/app.conf").as_deref(), Some("x"));
    }

    #[test]
    fn download_errors_fail_the_item() {
        let mut h = Harness::new();
        h.fake.respond("smbclient", 1, "NT_STATUS_OBJECT_NAME_NOT_FOUND listing \\apps\\app.conf");
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/app.conf", "R", "", "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Error);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed);
        assert!(r.items[0].detail.as_deref().unwrap().contains("NT_STATUS_OBJECT_NAME_NOT_FOUND"), "{:?}", r.items[0].detail);
        assert!(!h.sys.path("/srv/app.conf").exists());
    }

    #[test]
    fn user_scope_paths_use_the_users_home() {
        let mut h = Harness::new();
        let u = jdoe();
        serve(&h, &[("app.conf", "mine")]);
        gpo(&mut h, "G", "User", FILE, &files_xml(&[file("1", SRC, "%UserProfile%\\.config\\app.conf", "U", RP, "")]));
        let r = h.run_with(&FilesUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/home/jdoe/.config/app.conf").as_deref(), Some("mine"));
        h.gpo_dirs.clear();
        h.run_with(&FilesUser, None, Some(&u));
        assert!(h.file("/home/jdoe/.config/app.conf").is_none());
        assert!(!h.sys.path("/home/jdoe").exists(), "the folders it created went too");
        // Without a user (computer refresh) the user CSE does nothing.
        assert_eq!(h.run(&FilesUser).status, CseStatus::NotApplicable);
    }

    /// The review's attack: `ln -s /var/log /tmp/build` by an ordinary user,
    /// then a Delete of `/tmp/build/*.log`. (Here every file of the test run
    /// is an ordinary user's: only root is trusted.)
    #[test]
    fn an_ordinary_users_link_refuses_the_item() {
        let mut h = Harness::new();
        h.put("/var/log/syslog.log", "keep");
        std::fs::create_dir_all(h.sys.path("/tmp")).unwrap();
        std::os::unix::fs::symlink("/var/log", h.sys.path("/tmp/build")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", "", "/tmp/build/*.log", "D", "", ""), file("2", SRC, "/tmp/build/new.log", "R", "", "")]));
        crate::cse::gpp::fsops::TRUSTED_FOR_TESTS.with(|t| t.set(Some(0)));
        let r = h.run(&Files);
        crate::cse::gpp::fsops::TRUSTED_FOR_TESTS.with(|t| t.set(None));
        for i in &r.items {
            assert_eq!(i.outcome, ItemOutcome::Skipped, "{i:?}");
            assert!(i.detail.as_deref().unwrap().contains("/tmp/build is a symbolic link owned by uid"), "{i:?}");
        }
        assert_eq!(h.file("/var/log/syslog.log").as_deref(), Some("keep"));
        assert!(!h.sys.path("/var/log/new.log").exists());
        assert!(!h.fake.ran("smbclient"));
    }

    #[test]
    fn large_files_are_not_replaced_or_backed_up() {
        let mut h = Harness::new();
        h.put("/srv/big.img", "");
        std::fs::OpenOptions::new().write(true).open(h.sys.path("/srv/big.img")).unwrap().set_len(super::MAX_FILE + 1).unwrap();
        serve(&h, &[("app.conf", "new")]);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/big.img", "R", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().unwrap().contains("larger than 16 MiB"), "{:?}", r.items);
        assert!(!h.sys.path(GPP_BACKUP_DIR).exists());
        assert_eq!(std::fs::metadata(h.sys.path("/srv/big.img")).unwrap().len(), super::MAX_FILE + 1);
    }

    /// `lgp leave` with a user it cannot resolve (uid 0 stands for unknown):
    /// nothing is done as root; the records stay so leave names them.
    #[test]
    fn an_unknown_user_is_never_root() {
        let mut h = Harness::new();
        let u = jdoe();
        serve(&h, &[("app.conf", "mine")]);
        gpo(&mut h, "G", "User", FILE, &files_xml(&[file("1", SRC, "%UserProfile%\\app.conf", "U", RP, "")]));
        h.run_with(&FilesUser, None, Some(&u));
        assert_eq!(h.file("/home/jdoe/app.conf").as_deref(), Some("mine"));
        h.gpo_dirs.clear();
        let unknown = crate::cse::UserInfo { name: "jdoe".into(), uid: 0, gid: 0, home: String::new() };
        h.target = crate::cse::Target { leaving: true, ..Default::default() };
        let r = h.run_with(&FilesUser, None, Some(&unknown));
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().unwrap().contains("as root"), "{:?}", r.items);
        assert_eq!(h.file("/home/jdoe/app.conf").as_deref(), Some("mine"));
        assert!(h.state.cse.keys().any(|k| k.starts_with("gpp-files-user")), "kept for leave to name: {:?}", h.state.cse.keys());
        // Resolved again, the removal goes through.
        h.run_with(&FilesUser, None, Some(&u));
        assert!(h.file("/home/jdoe/app.conf").is_none());
    }

    /// The lab's case: a File item wrote /opt/link/x while /opt/link was a
    /// folder; the admin then made /opt/link a (root's) link to /etc. The file
    /// went with the folder: the removal is done, with one warning, and nothing
    /// is deleted through the link. Likewise for a folder made again (another inode).
    #[test]
    fn a_replaced_folder_ends_the_removal_without_following_it() {
        for relink in [true, false] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "new")]);
            std::fs::create_dir_all(h.sys.path("/opt/link")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/opt/link/x", "U", RP, "")]));
            h.run(&Files);
            assert_eq!(h.file("/opt/link/x").as_deref(), Some("new"));
            if relink {
                std::fs::remove_dir_all(h.sys.path("/opt/link")).unwrap();
                h.put("/etc/x", "etc's own");
                std::os::unix::fs::symlink("/etc", h.sys.path("/opt/link")).unwrap();
            } else {
                // Moved away (so the new folder cannot reuse its inode), and made again.
                std::fs::rename(h.sys.path("/opt/link"), h.sys.path("/opt/link-old")).unwrap();
                h.put("/opt/link/x", "someone else's");
            }
            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
            assert_eq!(r.warnings.iter().filter(|w| w.contains("gone or was replaced")).count(), 1, "{:?}", r.warnings);
            if relink {
                assert_eq!(h.file("/etc/x").as_deref(), Some("etc's own"));
            } else {
                assert_eq!(h.file("/opt/link/x").as_deref(), Some("someone else's"));
            }
            // Dropped: not retried at the next refresh.
            let r = h.run(&Files);
            assert!(r.items.is_empty() && r.warnings.is_empty(), "{:?} {:?}", r.items, r.warnings);
            assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
        }
    }

    /// A file lgp created in a sticky folder others can write to, which then
    /// gained a second link elsewhere: Replace is refused meanwhile, and
    /// removing the item deletes lgp's name only; the other name keeps its
    /// content and mode.
    #[test]
    fn removal_completes_when_the_file_gained_another_link() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/tmp")).unwrap();
        std::fs::set_permissions(h.sys.path("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/tmp/app.conf", "R", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        std::fs::hard_link(h.sys.path("/tmp/app.conf"), h.sys.path("/srv/other")).unwrap();
        let before = mode(&h, "/srv/other");

        // While the link is there, Replace is refused (it reads the file first).
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("/tmp/app.conf has other links")), "{:?}", r.items);
        assert_eq!(h.file("/srv/other").as_deref(), Some("from gpo"));

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(h.file("/tmp/app.conf").is_none());
        assert_eq!(h.file("/srv/other").as_deref(), Some("from gpo"));
        assert_eq!(mode(&h, "/srv/other"), before);
        // Done: nothing left to retry at the next refresh.
        let r = h.run(&Files);
        assert!(r.items.is_empty(), "{:?}", r.items);
        assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
    }

    /// A Replace item over an existing file in a sticky folder others can write
    /// to, which then gained a second link: Replace is refused meanwhile, and
    /// removing the item puts lgp's backup back as a new file under that name
    /// only; the other name keeps the GPO's content and mode.
    #[test]
    fn removal_restores_a_replaced_file_under_its_name_only() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        std::fs::create_dir_all(h.sys.path("/tmp")).unwrap();
        std::fs::set_permissions(h.sys.path("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        h.put("/tmp/app.conf", "original");
        std::fs::set_permissions(h.sys.path("/tmp/app.conf"), std::fs::Permissions::from_mode(0o640)).unwrap();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &files_xml(&[format!(
                r#"<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="app.conf" image="1" uid="{{1}}" {RP}><Properties action="R" fromPath="{SRC}" targetPath="/tmp/app.conf" readOnly="1" archive="0" hidden="0" suppress="0"/></File>"#
            )]),
        );
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!((h.file("/tmp/app.conf").as_deref(), mode(&h, "/tmp/app.conf")), (Some("from gpo"), 0o440));
        let backup_dir = h.sys.path(GPP_BACKUP_DIR);
        let backups = || std::fs::read_dir(&backup_dir).map(|d| d.count()).unwrap_or(0);
        assert_eq!(backups(), 1, "the original is backed up");
        std::fs::hard_link(h.sys.path("/tmp/app.conf"), h.sys.path("/srv/other")).unwrap();

        // While the link is there, Replace is refused (it reads the file first).
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("/tmp/app.conf has other links")), "{:?}", r.items);

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!((h.file("/tmp/app.conf").as_deref(), mode(&h, "/tmp/app.conf")), (Some("original"), 0o640), "the original is back");
        assert_eq!(std::fs::metadata(h.sys.path("/tmp/app.conf")).unwrap().nlink(), 1, "as a new file");
        assert_eq!((h.file("/srv/other").as_deref(), mode(&h, "/srv/other")), (Some("from gpo"), 0o440), "the other name is left");
        assert_eq!(backups(), 0, "the backup is gone");
        let r = h.run(&Files);
        assert!(r.items.is_empty() && r.warnings.is_empty(), "{:?} {:?}", r.items, r.warnings);
        assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
    }

    /// An Update item made an existing file read-only in a sticky folder others
    /// can write to, and the file then gained another link: removing the item
    /// leaves that file's mode (with a warning) and still undoes the rest.
    #[test]
    fn removal_leaves_a_mode_it_cannot_set_back_and_undoes_the_rest() {
        let mut h = Harness::new();
        serve(&h, &[("a.conf", "A"), ("b.conf", "B")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        std::fs::create_dir_all(h.sys.path("/tmp")).unwrap();
        std::fs::set_permissions(h.sys.path("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        h.put("/tmp/b.conf", "local b");
        std::fs::set_permissions(h.sys.path("/tmp/b.conf"), std::fs::Permissions::from_mode(0o644)).unwrap();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &files_xml(&[format!(
                r#"<File clsid="{{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}}" name="conf" image="2" uid="{{1}}" {RP}><Properties action="U" fromPath="\\fs01\share\conf\*.conf" targetPath="/tmp" readOnly="1" archive="0" hidden="0" suppress="0"/></File>"#
            )]),
        );
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/tmp/a.conf").as_deref(), Some("A"), "created");
        assert_eq!((h.file("/tmp/b.conf").as_deref(), mode(&h, "/tmp/b.conf")), (Some("local b"), 0o444), "only made read-only");
        std::fs::hard_link(h.sys.path("/tmp/b.conf"), h.sys.path("/srv/other")).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/other"), std::fs::Permissions::from_mode(0o640)).unwrap();

        // While the link is there, Update would make it read-only again: refused.
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("/tmp/b.conf has other links")), "{:?}", r.items);
        assert_eq!(mode(&h, "/srv/other"), 0o640);

        // Newest first: b.conf's mode is refused (a warning), then a.conf is removed.
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(r.warnings.iter().any(|w| w.contains("/tmp/b.conf has other links") && w.contains("not set back to 644")), "{:?}", r.warnings);
        assert!(h.file("/tmp/a.conf").is_none(), "the rest is undone");
        assert_eq!(mode(&h, "/srv/other"), 0o640, "the other name's mode is left");
        assert_eq!(h.file("/srv/other").as_deref(), Some("local b"));
        // Cleared: nothing is skipped or retried at the next refresh.
        let r = h.run(&Files);
        assert!(r.items.is_empty() && r.warnings.is_empty(), "{:?} {:?}", r.items, r.warnings);
        assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
    }

    fn chmod(h: &Harness, p: &str, mode: u32) {
        std::fs::set_permissions(h.sys.path(p), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Runs `f` in the next [`put_file`], between its look at the file and its change.
    fn before_change(f: impl FnOnce() + 'static) {
        super::BEFORE_CHANGE_FOR_TESTS.with(|b| *b.borrow_mut() = Some(Box::new(f)));
    }

    /// Runs `f` in the next [`put_file`] that writes a new file, right after the write.
    fn after_write(f: impl FnOnce() + 'static) {
        super::AFTER_WRITE_FOR_TESTS.with(|b| *b.borrow_mut() = Some(Box::new(f)));
    }

    fn recorded_files(h: &Harness) -> Vec<Written> {
        let st: Records<FileRecord> = h.state.cse_get("gpp-files").unwrap();
        st.items.values().flat_map(|r| r.record.files.clone()).collect()
    }

    /// A file appeared in a folder other users can write to after lgp found
    /// the name free: the write is refused, nothing is recorded, and removing
    /// the item (once the folder is private) leaves that file, which lgp did not create.
    #[test]
    fn a_refused_new_file_leaves_no_record() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv/drop")).unwrap();
        chmod(&h, "/srv/drop", 0o777);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/drop/app.conf", "U", RP, "")]));
        let appears = h.sys.path("/srv/drop/app.conf");
        before_change(move || std::fs::write(appears, "not lgp's").unwrap());
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("lgp only creates new files there")), "{:?}", r.items);
        assert_eq!(h.file("/srv/drop/app.conf").as_deref(), Some("not lgp's"));
        assert_eq!(recorded_files(&h), vec![], "a refused change leaves no record");

        chmod(&h, "/srv/drop", 0o755);
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(h.file("/srv/drop/app.conf").as_deref(), Some("not lgp's"));
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// Replace read the file, then its folder became writable by others: the
    /// write is refused, the backup goes, and removing the item leaves the
    /// file's later content and mode.
    #[test]
    fn a_refused_replace_leaves_no_record_or_backup() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        h.put("/srv/d/app.conf", "original");
        chmod(&h, "/srv/d/app.conf", 0o640);
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/d/app.conf", "R", RP, "")]));
        let dir = h.sys.path("/srv/d");
        before_change(move || std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap());
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert_eq!((h.file("/srv/d/app.conf").as_deref(), mode(&h, "/srv/d/app.conf")), (Some("original"), 0o640));
        assert_eq!(recorded_files(&h), vec![], "a refused change leaves no record");
        assert_eq!(std::fs::read_dir(h.sys.path(GPP_BACKUP_DIR)).map(|d| d.count()).unwrap_or(0), 0, "nor a backup");

        chmod(&h, "/srv/d", 0o755);
        h.put("/srv/d/app.conf", "edited locally");
        chmod(&h, "/srv/d/app.conf", 0o600);
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!((h.file("/srv/d/app.conf").as_deref(), mode(&h, "/srv/d/app.conf")), (Some("edited locally"), 0o600));
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// Update of an existing file that has another link, in a sticky folder
    /// others can write to: its mode is not changed, nothing is recorded, and
    /// removing the item later leaves the mode the admin set meanwhile.
    #[test]
    fn a_refused_mode_change_leaves_no_record() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/tmp")).unwrap();
        chmod(&h, "/tmp", 0o1777);
        h.put("/tmp/app.conf", "local");
        chmod(&h, "/tmp/app.conf", 0o644);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        std::fs::hard_link(h.sys.path("/tmp/app.conf"), h.sys.path("/srv/other")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/tmp/app.conf", "U", RP, "").replace(r#"readOnly="0""#, r#"readOnly="1""#)]));
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("/tmp/app.conf has other links")), "{:?}", r.items);
        assert_eq!(mode(&h, "/tmp/app.conf"), 0o644);
        assert_eq!(recorded_files(&h), vec![], "a refused change leaves no record");

        std::fs::remove_file(h.sys.path("/srv/other")).unwrap();
        chmod(&h, "/tmp/app.conf", 0o600);
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(mode(&h, "/tmp/app.conf"), 0o600, "lgp never changed it");
        assert!(r.changes.is_empty() && r.warnings.is_empty(), "{:?} {:?}", r.changes, r.warnings);
    }

    fn recorded_dirs(h: &Harness) -> Vec<String> {
        let st: Records<FileRecord> = h.state.cse_get("gpp-files").unwrap();
        st.items.values().flat_map(|r| r.record.dirs.clone()).collect()
    }

    fn backups(h: &Harness) -> usize {
        std::fs::read_dir(h.sys.path(GPP_BACKUP_DIR)).map(|d| d.count()).unwrap_or(0)
    }

    /// Injects a failure into the file operations on `path` (as errors show it) until [`no_fault`].
    fn fault(at: Fault, path: &str) {
        FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = Some((at, path.to_owned())));
    }

    fn no_fault() {
        FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = None);
    }

    /// Makes `dir` a folder lgp cannot write to (mode 0555). Root may write
    /// there anyway, so as root the same failure is injected at the first
    /// change of `path`.
    fn not_writable(h: &Harness, dir: &str, path: &str) {
        chmod(h, dir, 0o555);
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            fault(Fault::BeforeChange, path);
        }
    }

    /// AC1 (the review's probe): a new file in a folder lgp cannot write to at
    /// the time fails before anything is written, so nothing is recorded; once
    /// the admin puts their own file there, removing the item leaves it.
    #[test]
    fn ac1_a_new_file_that_fails_before_it_is_written_leaves_no_record() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv/ro")).unwrap();
        not_writable(&h, "/srv/ro", "/srv/ro/app.conf");
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/ro/app.conf", "U", RP, "")]));
        let r = h.run(&Files);
        no_fault();
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("Permission denied")), "{:?}", r.items);
        assert!(h.file("/srv/ro/app.conf").is_none());
        assert_eq!(recorded_files(&h), vec![], "nothing was written, so nothing is recorded");

        chmod(&h, "/srv/ro", 0o755);
        h.put("/srv/ro/app.conf", "the admin's own");
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(h.file("/srv/ro/app.conf").as_deref(), Some("the admin's own"));
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// AC2: a Replace that read and backed up the file, then failed before the
    /// write, keeps no backup and records no mode; removing the item leaves
    /// the file's later content and mode.
    #[test]
    fn ac2_a_replace_that_fails_before_the_write_keeps_no_backup_or_mode() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        h.put("/srv/ro/app.conf", "original");
        chmod(&h, "/srv/ro/app.conf", 0o640);
        not_writable(&h, "/srv/ro", "/srv/ro/app.conf");
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/ro/app.conf", "R", RP, "")]));
        let r = h.run(&Files);
        no_fault();
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert_eq!((h.file("/srv/ro/app.conf").as_deref(), mode(&h, "/srv/ro/app.conf")), (Some("original"), 0o640));
        assert_eq!(recorded_files(&h), vec![], "no mode or owner recorded");
        assert_eq!(backups(&h), 0, "no backup kept");

        chmod(&h, "/srv/ro", 0o755);
        h.put("/srv/ro/app.conf", "edited locally");
        chmod(&h, "/srv/ro/app.conf", 0o600);
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!((h.file("/srv/ro/app.conf").as_deref(), mode(&h, "/srv/ro/app.conf")), (Some("edited locally"), 0o600));
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// AC3: an error after the first change keeps the record, since the file
    /// may be there; removing the item deletes it. In a folder lgp trusts the
    /// first change is the rename; in a sticky one others can write to, the
    /// file created in place.
    #[test]
    fn ac3_an_error_after_the_first_change_keeps_the_record() {
        for (dir, dir_mode) in [("/srv/d", 0o755), ("/srv/shared", 0o1777)] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path(dir)).unwrap();
            chmod(&h, dir, dir_mode);
            let path = format!("{dir}/app.conf");
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, &path, "U", RP, "")]));
            fault(Fault::AfterChange, &path);
            let r = h.run(&Files);
            no_fault();
            assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{dir}: {:?}", r.items);
            assert!(h.file(&path).is_some(), "{dir}: the file is there");
            let files = recorded_files(&h);
            assert!(files.len() == 1 && files[0].created && files[0].path == path, "{dir}: {files:?}");

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{dir}: {:?}", r.items);
            assert!(h.file(&path).is_none(), "{dir}: removing the item deletes it");
        }
    }

    /// AC5: a new file whose name is too long for any entry: the folders made
    /// for it before the write failed are recorded, the file is not (it was
    /// never written), and removing the item deletes the folders.
    #[test]
    fn ac5_folders_made_before_a_failed_write_are_recorded() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        let path = format!("/srv/new/sub/{}", "n".repeat(256));
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, &path, "U", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("too long")), "{:?}", r.items);
        assert!(h.sys.path("/srv/new/sub").is_dir());
        assert_eq!(recorded_dirs(&h), vec!["/srv/new".to_string(), "/srv/new/sub".into()]);
        assert_eq!(recorded_files(&h), vec![], "the file was never written");

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(!h.sys.path("/srv/new").exists(), "the folders it made are gone");
        assert!(h.sys.path("/srv").is_dir());
        assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
    }

    /// AC1: a folder appeared at the target between lgp's look and its write:
    /// the write fails before changing anything, so nothing is recorded, and
    /// removing the item leaves the file put there later.
    #[test]
    fn ac1_a_folder_at_the_target_leaves_no_record() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/app.conf", "U", RP, "")]));
        let appears = h.sys.path("/srv/app.conf");
        before_change(move || std::fs::create_dir(appears).unwrap());
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert_eq!(recorded_files(&h), vec![], "nothing was written, so nothing is recorded");

        std::fs::remove_dir(h.sys.path("/srv/app.conf")).unwrap();
        h.put("/srv/app.conf", "someone else's");
        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(h.file("/srv/app.conf").as_deref(), Some("someone else's"));
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// AC5: the same folders made again by a later failed refresh (they were
    /// removed meanwhile) are recorded once.
    #[test]
    fn ac5_folders_made_by_two_failed_refreshes_are_recorded_once() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        let path = format!("/srv/new/sub/{}", "n".repeat(256));
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, &path, "U", RP, "")]));
        for _ in 0..2 {
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
            assert!(h.sys.path("/srv/new/sub").is_dir());
            assert_eq!(recorded_dirs(&h), vec!["/srv/new".to_string(), "/srv/new/sub".into()]);
            std::fs::remove_dir_all(h.sys.path("/srv/new")).unwrap();
        }
    }

    /// AC1: a folder lgp made before the write failed, then a refresh after
    /// the admin removed its existing parent makes both: the record lists the
    /// parent after its subfolder. Whether that refresh writes the file or
    /// fails too (refused, or a name too long), removing the item removes
    /// every folder lgp made.
    #[test]
    fn ac1_folders_made_again_with_their_parent_are_all_removed() {
        let long = format!("/srv/new/sub/{}", "n".repeat(256));
        let short = "/srv/new/sub/app.conf";
        // (target, fail by injection, second refresh writes)
        for (path, inject, second_writes) in [(short, true, true), (short, true, false), (long.as_str(), false, false)] {
            let case = format!("injected: {inject}, second refresh writes: {second_writes}");
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv/new")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, path, "U", RP, "")]));
            for (n, writes) in [false, second_writes].into_iter().enumerate() {
                no_fault();
                if inject && !writes {
                    fault(Fault::BeforeChange, path);
                }
                let r = h.run(&Files);
                let want = if writes { ItemOutcome::Applied } else { ItemOutcome::Failed };
                assert_eq!(r.items[0].outcome, want, "{case}: {:?}", r.items);
                assert!(h.sys.path("/srv/new/sub").is_dir(), "{case}");
                if n == 0 {
                    assert_eq!(recorded_dirs(&h), vec!["/srv/new/sub".to_string()], "{case}");
                    // The admin removes the folder that was there before lgp.
                    std::fs::remove_dir_all(h.sys.path("/srv/new")).unwrap();
                }
            }
            no_fault();
            assert_eq!(recorded_dirs(&h), vec!["/srv/new/sub".to_string(), "/srv/new".into()], "{case}");

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{case}: {:?}", r.items);
            assert!(!h.sys.path("/srv/new").exists(), "{case}: the folders it made are gone: {:?}", r.changes);
            assert!(h.sys.path("/srv").is_dir(), "{case}");
            for d in ["/srv/new/sub", "/srv/new"] {
                assert!(r.changes.contains(&format!("removed {d}")), "{case}: {:?}", r.changes);
            }
            assert!(r.warnings.is_empty(), "{case}: {:?}", r.warnings);
            assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{case}");
        }
    }

    /// AC3: a record in made order (parent first) removes both folders, and a
    /// folder holding the admin's file keeps it and the folders above it.
    #[test]
    fn ac3_folders_in_made_order_are_removed_unless_they_hold_something() {
        for admin_file in [false, true] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/new/sub/app.conf", "U", RP, "")]));
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?}", r.items);
            assert_eq!(recorded_dirs(&h), vec!["/srv/new".to_string(), "/srv/new/sub".into()]);
            if admin_file {
                h.put("/srv/new/sub/admin.conf", "mine");
            }

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
            assert!(!h.sys.path("/srv/new/sub/app.conf").exists());
            if admin_file {
                assert_eq!(h.file("/srv/new/sub/admin.conf").as_deref(), Some("mine"));
                assert_eq!(r.changes, vec!["removed /srv/new/sub/app.conf".to_string()]);
            } else {
                assert!(!h.sys.path("/srv/new").exists(), "the folders it made are gone");
                let want = ["removed /srv/new/sub/app.conf", "removed /srv/new/sub", "removed /srv/new"];
                assert_eq!(r.changes, want.map(String::from).to_vec());
            }
            assert!(h.sys.path("/srv").is_dir());
        }
    }

    /// AC1: the admin removed a folder lgp made for a new file, and the next
    /// refresh made it again and wrote the file again: removing the item
    /// removes the file and every folder lgp made, with no warning.
    #[test]
    fn ac1_a_file_written_again_in_a_folder_made_again_is_removed() {
        for removed in ["/srv/new", "/srv/new/sub"] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/new/sub/app.conf", "U", RP, "")]));
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{removed}: {:?}", r.items);
            // Renamed, not deleted, until the folders exist again: a freed inode could be reused, and a
            // folder made again with the same identity would hide the case.
            std::fs::rename(h.sys.path(removed), h.sys.path("/gone")).unwrap();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{removed}: {:?}", r.items);
            assert_eq!(h.file("/srv/new/sub/app.conf").as_deref(), Some("from gpo"), "{removed}");
            std::fs::remove_dir_all(h.sys.path("/gone")).unwrap();

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{removed}: {:?}", r.items);
            assert!(r.warnings.is_empty(), "{removed}: {:?}", r.warnings);
            let want = ["removed /srv/new/sub/app.conf", "removed /srv/new/sub", "removed /srv/new"];
            assert_eq!(r.changes, want.map(String::from).to_vec(), "{removed}");
            assert!(!h.sys.path("/srv/new").exists(), "{removed}");
            assert!(h.sys.path("/srv").is_dir(), "{removed}");
            assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{removed}: {:?}", h.state.cse.keys());
        }
    }

    /// AC2: the admin replaced the folder lgp made with their own, holding
    /// their own file. Left so (or met by a refresh that finds the item's
    /// content there already, and so writes nothing), removing the item keeps
    /// their file and folder, with the warning. Update leaves an existing
    /// file's content alone; Replace compares it with the item's.
    #[test]
    fn ac2_a_folder_swapped_in_by_the_admin_keeps_their_file() {
        for (action, refresh_between) in [("U", false), ("U", true), ("R", false), ("R", true)] {
            let case = format!("{action}, refresh between: {refresh_between}");
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/new/sub/app.conf", action, RP, "")]));
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{case}: {:?}", r.items);
            // Renamed, not deleted: their folder must not reuse the freed inode, or it would look like lgp's.
            std::fs::rename(h.sys.path("/srv/new/sub"), h.sys.path("/gone")).unwrap();
            let theirs = if refresh_between { "from gpo" } else { "theirs" };
            h.put("/srv/new/sub/app.conf", theirs);
            if refresh_between {
                let r = h.run(&Files);
                assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
                assert!(r.changes.is_empty(), "{case}: nothing written: {:?}", r.changes);
            }

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{case}: {:?}", r.items);
            assert_eq!(r.warnings.len(), 1, "{case}: {:?}", r.warnings);
            assert!(r.warnings[0].contains("gone or was replaced"), "{case}: {:?}", r.warnings);
            assert!(r.changes.is_empty(), "{case}: {:?}", r.changes);
            assert_eq!(h.file("/srv/new/sub/app.conf").as_deref(), Some(theirs), "{case}");
        }
    }

    /// The folder lgp wrote a new file in is swapped right after the write,
    /// before lgp records it: moved away, and a folder holding someone else's
    /// app.conf takes its place then (replaced in the gap) or later (removed in
    /// the gap). The record keeps the folder the write went through, so
    /// removing the item warns and leaves their file.
    #[test]
    fn a_folder_swapped_right_after_the_write_keeps_their_file() {
        for replaced_in_gap in [false, true] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/new/sub/app.conf", "U", RP, "")]));
            let (sub, gone, theirs) = (h.sys.path("/srv/new/sub"), h.sys.path("/gone"), h.sys.path("/srv/new/sub/app.conf"));
            after_write(move || {
                // Renamed, not deleted: their folder must not reuse the freed inode, or it would look like lgp's.
                std::fs::rename(&sub, gone).unwrap();
                if replaced_in_gap {
                    std::fs::create_dir(&sub).unwrap();
                    std::fs::write(theirs, "theirs").unwrap();
                }
            });
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{replaced_in_gap}: {:?}", r.items);
            if !replaced_in_gap {
                h.put("/srv/new/sub/app.conf", "theirs");
            }

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{replaced_in_gap}: {:?}", r.items);
            assert_eq!(r.warnings.len(), 1, "{replaced_in_gap}: {:?}", r.warnings);
            assert!(r.warnings[0].contains("gone or was replaced"), "{replaced_in_gap}: {:?}", r.warnings);
            assert!(r.changes.is_empty(), "{replaced_in_gap}: {:?}", r.changes);
            assert_eq!(h.file("/srv/new/sub/app.conf").as_deref(), Some("theirs"), "{replaced_in_gap}");
        }
    }

    /// AC3: a record as lgp kept it before reads and removes as before: with
    /// the file's folder, or without one (an older lgp's), the file and its
    /// folders go; with a folder no longer there, the file stays, with the
    /// warning.
    #[test]
    fn ac3_records_kept_before_remove_as_before() {
        for kept in ["its folder", "no folder", "another folder"] {
            let mut h = Harness::new();
            serve(&h, &[("app.conf", "from gpo")]);
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/new/sub/app.conf", "U", RP, "")]));
            h.run(&Files);
            let dir = std::fs::metadata(h.sys.path("/srv/new/sub")).unwrap();
            let items = h.state.cse.get_mut("gpp-files").unwrap()["items"].as_object_mut().unwrap();
            let record = &mut items.values_mut().next().unwrap()["record"];
            assert_eq!(record["dirs"], serde_json::json!(["/srv/new", "/srv/new/sub"]));
            let written = &mut record["files"][0];
            assert_eq!(*written, serde_json::json!({ "path": "/srv/new/sub/app.conf", "created": true, "dir": [dir.dev(), dir.ino()] }));
            match kept {
                "no folder" => drop(written.as_object_mut().unwrap().remove("dir")),
                "another folder" => written["dir"] = serde_json::json!([dir.dev(), dir.ino() + 1]),
                _ => {}
            }

            h.gpo_dirs.clear();
            let r = h.run(&Files);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{kept}: {:?}", r.items);
            if kept == "another folder" {
                assert_eq!(r.warnings.len(), 1, "{kept}: {:?}", r.warnings);
                assert!(r.warnings[0].contains("gone or was replaced"), "{kept}: {:?}", r.warnings);
                assert!(r.changes.is_empty(), "{kept}: {:?}", r.changes);
                assert_eq!(h.file("/srv/new/sub/app.conf").as_deref(), Some("from gpo"), "{kept}");
            } else {
                assert!(r.warnings.is_empty(), "{kept}: {:?}", r.warnings);
                let want = ["removed /srv/new/sub/app.conf", "removed /srv/new/sub", "removed /srv/new"];
                assert_eq!(r.changes, want.map(String::from).to_vec(), "{kept}");
            }
            assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{kept}: {:?}", h.state.cse.keys());
        }
    }

    /// A removal that fails partway still reports what it removed before the
    /// error: the file and the folder it was in.
    #[test]
    fn folders_removed_before_an_error_are_reported() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/w/x/y/app.conf", "U", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?}", r.items);
        not_writable(&h, "/srv/w", "/srv/w/x");

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        chmod(&h, "/srv/w", 0o755);
        no_fault();
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert_eq!(r.changes, vec!["removed /srv/w/x/y/app.conf".to_string(), "removed /srv/w/x/y".into()]);
        assert!(h.sys.path("/srv/w/x").is_dir());
    }

    /// AC7: records an older lgp kept of paths whose names are too long for
    /// any entry (the file, or a folder on the way to it) are removed without
    /// error: such a path cannot be there.
    #[test]
    fn ac7_a_record_of_a_name_too_long_is_removed() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo")]);
        std::fs::create_dir_all(h.sys.path("/srv/new/sub")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/app.conf", "U", RP, "")]));
        h.run(&Files);
        let long = "n".repeat(256);
        let mut st: Records<FileRecord> = h.state.cse_get("gpp-files").unwrap();
        for r in st.items.values_mut() {
            r.record.files = [format!("/srv/new/sub/{long}"), format!("/srv/{long}/f")]
                .into_iter()
                .map(|path| Written { path, created: true, ..Default::default() })
                .collect();
        }
        h.state.cse_set("gpp-files", &st);

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(!h.state.cse.keys().any(|k| k.starts_with("gpp-files")), "{:?}", h.state.cse.keys());
        assert!(h.sys.path("/srv/new/sub").is_dir());
    }

    /// A refusal, or an error before the first change (AC1), is found under
    /// the context the file operations add on the way up: what this call
    /// recorded goes with its backup, and an earlier record stays. Another
    /// error under the same context (AC3) keeps both.
    #[test]
    fn a_refusal_under_context_still_drops_this_calls_record() {
        let h = Harness::new();
        let earlier = Written { path: "/srv/a".into(), created: true, ..Default::default() };
        let this_call = |h: &Harness| {
            let backup = save_backup(&h.sys, &held_backups(&h.state), "/srv/b", b"old").unwrap();
            assert_eq!(h.file(&backup).as_deref(), Some("old"));
            (Written { path: "/srv/b".into(), backup: Some(backup.clone()), mode: Some(0o644), ..Default::default() }, backup)
        };
        let refused = || anyhow::Error::new(crate::cse::gpp::fsops::Refusal { why: "refused: test".into(), other_links: false });
        let failed_early = || crate::cse::gpp::fsops::unchanged::<()>(Err(anyhow::anyhow!("Permission denied"))).unwrap_err();

        for (layers, was_refused) in [(1, true), (2, true), (1, false), (2, false)] {
            let (w, backup) = this_call(&h);
            let mut record = FileRecord { target: "/srv".into(), files: vec![earlier.clone(), w], dirs: vec![] };
            let mut e = (if was_refused { refused() } else { failed_early() }).context("cannot write /srv/b");
            if layers == 2 {
                e = e.context("outer");
            }
            assert!(!may_have_changed(&e), "{e:#}");
            let r: Result<()> = Err(e);
            assert!(unrecord_unchanged(&h.sys, &mut record, 1, r).is_err());
            assert_eq!(record.files, vec![earlier.clone()], "{layers} layer(s) of context");
            assert!(h.file(&backup).is_none(), "the backup goes too");
        }

        let (w, backup) = this_call(&h);
        let mut record = FileRecord { target: "/srv".into(), files: vec![earlier.clone(), w.clone()], dirs: vec![] };
        let r: Result<()> = Err(anyhow::anyhow!("no space left on device").context("cannot write /srv/b"));
        assert!(unrecord_unchanged(&h.sys, &mut record, 1, r).is_err());
        assert_eq!(record.files, vec![earlier, w]);
        assert_eq!(h.file(&backup).as_deref(), Some("old"));
    }

    /// Each recorded file's path and backup name, in record order.
    fn recorded_backups(h: &Harness) -> Vec<(String, Option<String>)> {
        let st: Records<FileRecord> = h.state.cse_get("gpp-files").unwrap();
        let mut items: Vec<_> = st.items.into_values().collect();
        items.sort_by_key(|r| r.seq);
        items.into_iter().flat_map(|r| r.record.files).map(|w| (w.path, w.backup)).collect()
    }

    /// GPP Files backup names follow the same rule as lgp's own backups (AC1):
    /// a name a record holds stays taken when its file has gone. `/srv/a/b`
    /// and `/srv/a%b` share the first name; the second path takes the next one,
    /// so removing the first item never writes the second path's original
    /// into `/srv/a/b`, and removing the second restores its own.
    #[test]
    fn backup_names_a_name_a_record_holds_is_taken_though_its_file_is_missing() {
        let mut h = Harness::new();
        h.put("/srv/a/b", "original of /srv/a/b\n");
        h.put("/srv/a%b", "original of /srv/a%b\n");
        serve(&h, &[("app.conf", "from gpo\n")]);
        let one = file("1", SRC, "/srv/a/b", "R", RP, "");
        let two = file("2", SRC, "/srv/a%b", "R", RP, "");
        let first = format!("{GPP_BACKUP_DIR}/srv%a%b");

        gpo(&mut h, "G", "Machine", FILE, &files_xml(std::slice::from_ref(&one)));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(recorded_backups(&h), [("/srv/a/b".to_string(), Some(first.clone()))]);
        std::fs::remove_file(h.sys.path(&first)).unwrap();

        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[one, two.clone()]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        let second = format!("{first}~1");
        assert_eq!(recorded_backups(&h), [("/srv/a/b".to_string(), Some(first.clone())), ("/srv/a%b".to_string(), Some(second.clone()))]);
        assert_eq!(h.file(&second).as_deref(), Some("original of /srv/a%b\n"));
        assert!(h.file(&first).is_none(), "the missing name is not made again");

        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[two]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(!r.changes.iter().any(|c| c.contains("restored")), "{:?}", r.changes);
        assert_eq!(h.file("/srv/a/b").as_deref(), Some("from gpo\n"), "its backup is missing: left as it is");

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.changes, ["restored the original /srv/a%b"]);
        assert_eq!(h.file("/srv/a%b").as_deref(), Some("original of /srv/a%b\n"));
        assert!(h.file(&second).is_none(), "the backup goes once restored");
    }

    /// AC2: a link at the first name, dangling or not, is a taken name: it is
    /// neither replaced nor written through, and the next name is used.
    #[test]
    fn backup_names_a_link_at_the_first_name_is_left_and_the_next_name_used() {
        for dangling in [true, false] {
            let mut h = Harness::new();
            h.put("/srv/a/b", "original\n");
            h.put("/srv/other", "other\n");
            serve(&h, &[("app.conf", "from gpo\n")]);
            let first = format!("{GPP_BACKUP_DIR}/srv%a%b");
            std::fs::create_dir_all(h.sys.path(GPP_BACKUP_DIR)).unwrap();
            let to = if dangling { h.sys.path("/nowhere") } else { h.sys.path("/srv/other") };
            std::os::unix::fs::symlink(&to, h.sys.path(&first)).unwrap();

            gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/a/b", "R", RP, "")]));
            let r = h.run(&Files);
            assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
            assert_eq!(recorded_backups(&h), [("/srv/a/b".to_string(), Some(format!("{first}~1")))], "dangling: {dangling}");
            assert_eq!(std::fs::read_link(h.sys.path(&first)).unwrap(), to, "the link is left as it was");
            assert!(!h.sys.path("/nowhere").exists(), "nothing written through the link");
            assert_eq!(h.file("/srv/other").as_deref(), Some("other\n"));

            h.gpo_dirs.clear();
            h.run(&Files);
            assert_eq!(h.file("/srv/a/b").as_deref(), Some("original\n"), "dangling: {dangling}");
        }
    }

    /// AC3: with no collision, the names are the ones lgp always gave, spelled
    /// out here: the path made a name, cut to 180 bytes at a character
    /// boundary (a two-byte character across the cut goes whole). The held set
    /// is read once, as in a run: the second backup of a path finds the first
    /// one's file and takes the next name.
    #[test]
    fn backup_names_without_a_collision_are_unchanged() {
        let h = Harness::new();
        let held = held_backups(&h.state);
        let save = |path: &str| {
            let name = save_backup(&h.sys, &held, path, b"old").unwrap();
            assert_eq!(h.file(&name).as_deref(), Some("old"));
            assert_eq!(std::fs::metadata(h.sys.path(&name)).unwrap().permissions().mode() & 0o7777, 0o600);
            name
        };
        assert_eq!(save("/etc/app.conf"), "/var/lib/lgp/backup/gpp/etc%app.conf");
        // "srv%" and 175 "x" are 179 bytes; "é" takes bytes 180 and 181.
        let long = format!("/srv/{}é{}", "x".repeat(175), "y".repeat(20));
        let cut = format!("/var/lib/lgp/backup/gpp/srv%{}", "x".repeat(175));
        assert_eq!(save(&long), cut);
        assert_eq!(save(&long), format!("{cut}~1"), "taken now: the next name");
    }

    /// The names other Files and Shortcuts records hold (a user's too) are
    /// taken, whether or not their files are there.
    #[test]
    fn backup_names_every_files_and_shortcuts_record_counts() {
        for owner in ["gpp-files-user:jdoe", "gpp-shortcuts", "gpp-shortcuts-user:jdoe"] {
            let mut h = Harness::new();
            let held = Written { path: "/srv/a%b".into(), backup: Some(format!("{GPP_BACKUP_DIR}/srv%a%b")), ..Default::default() };
            let mut st: Records<FileRecord> = Records::default();
            st.items.insert(
                "K".into(),
                crate::cse::gpp::Recorded {
                    gpo: "G".into(),
                    gpo_name: "G".into(),
                    kind: "File".into(),
                    name: "b".into(),
                    seq: 1,
                    tattoo: false,
                    pending: None,
                    record: FileRecord { target: "/srv/a%b".into(), files: vec![held], dirs: vec![] },
                },
            );
            h.state.cse_set(owner, &st);
            assert_eq!(save_backup(&h.sys, &held_backups(&h.state), "/srv/a/b", b"old").unwrap(), format!("{GPP_BACKUP_DIR}/srv%a%b~1"), "{owner}");
        }
    }

    /// A user's Shortcuts record that does not read as FileRecords (here a
    /// newer shape) fails no machine Files item: the backup names in its JSON
    /// stay taken, and the record is left as it is.
    #[test]
    fn backup_names_an_unreadable_record_keeps_its_names_and_fails_no_one() {
        let mut h = Harness::new();
        h.put("/srv/a/b", "original\n");
        serve(&h, &[("app.conf", "from gpo\n")]);
        let first = format!("{GPP_BACKUP_DIR}/srv%a%b");
        let unreadable = serde_json::json!({
            "items": { "K": { "seq": "first", "record": { "parts": [{ "file": { "path": "/srv/a%b", "backup": first } }] } } },
            "next": 1,
        });
        h.state.cse.insert("gpp-shortcuts-user:jdoe".into(), unreadable.clone());
        assert!(h.state.cse_get::<Records<FileRecord>>("gpp-shortcuts-user:jdoe").is_err(), "the record must not read");

        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/a/b", "R", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?}", r.items);
        assert_eq!(recorded_backups(&h), [("/srv/a/b".to_string(), Some(format!("{first}~1")))]);
        assert_eq!(h.state.cse["gpp-shortcuts-user:jdoe"], unreadable, "left as it is");

        h.gpo_dirs.clear();
        h.run(&Files);
        assert_eq!(h.file("/srv/a/b").as_deref(), Some("original\n"));
    }

    /// AC1: a record is judged by its JSON whether or not it reads as
    /// FileRecords. The same Shortcuts record, once in a shape that reads
    /// (`seq` a number) and once in one that does not, holds the same names,
    /// one of them in a field this version does not know, and the next backup
    /// takes the name after it both times.
    #[test]
    fn backup_names_a_record_holds_the_same_names_whether_or_not_it_reads() {
        let first = format!("{GPP_BACKUP_DIR}/srv%a%b");
        let mut helds = Vec::new();
        for (seq, reads) in [(serde_json::json!("first"), false), (serde_json::json!(1), true)] {
            let mut h = Harness::new();
            let record = serde_json::json!({
                "items": { "K": {
                    "gpo": "G", "gpo_name": "G", "kind": "Shortcut", "name": "b", "seq": seq, "tattoo": false,
                    "record": { "target": "/srv/a%b", "files": [], "parts": [{ "file": { "path": "/srv/a%b", "backup": first } }] },
                } },
                "next": 1,
            });
            h.state.cse.insert("gpp-shortcuts-user:jdoe".into(), record);
            assert_eq!(h.state.cse_get::<Records<FileRecord>>("gpp-shortcuts-user:jdoe").is_ok(), reads, "seq {seq}");
            let held = held_backups(&h.state);
            assert_eq!(save_backup(&h.sys, &held, "/srv/a/b", b"old").unwrap(), format!("{first}~1"), "seq {seq}");
            helds.push(held);
        }
        assert_eq!(helds[0], BTreeSet::from([first]));
        assert_eq!(helds[1], helds[0]);
    }

    /// AC2: a run that makes many backups reads the held names once.
    #[test]
    fn backup_names_a_run_reads_the_held_names_once() {
        let mut h = Harness::new();
        serve(&h, &[("app.conf", "from gpo\n")]);
        let items: Vec<String> = (0..5)
            .map(|i| {
                h.put(&format!("/srv/f{i}"), &format!("original {i}\n"));
                file(&i.to_string(), SRC, &format!("/srv/f{i}"), "R", RP, "")
            })
            .collect();
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&items));
        HELD_BUILT_FOR_TESTS.with(|n| n.set(0));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(recorded_backups(&h).iter().filter(|(_, b)| b.is_some()).count(), 5);
        assert_eq!(HELD_BUILT_FOR_TESTS.with(|n| n.get()), 1);
    }

    /// AC3: two new backups in one run whose paths share the first name get
    /// different names (the first is taken by its file), and removing each
    /// item restores its own original.
    #[test]
    fn backup_names_two_colliding_backups_in_one_run_differ() {
        let mut h = Harness::new();
        h.put("/srv/a/b", "original of /srv/a/b\n");
        h.put("/srv/a%b", "original of /srv/a%b\n");
        serve(&h, &[("app.conf", "from gpo\n")]);
        let first = format!("{GPP_BACKUP_DIR}/srv%a%b");
        gpo(&mut h, "G", "Machine", FILE, &files_xml(&[file("1", SRC, "/srv/a/b", "R", RP, ""), file("2", SRC, "/srv/a%b", "R", RP, "")]));
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(recorded_backups(&h), [("/srv/a/b".to_string(), Some(first.clone())), ("/srv/a%b".to_string(), Some(format!("{first}~1")))]);

        h.gpo_dirs.clear();
        let r = h.run(&Files);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert_eq!(h.file("/srv/a/b").as_deref(), Some("original of /srv/a/b\n"));
        assert_eq!(h.file("/srv/a%b").as_deref(), Some("original of /srv/a%b\n"));
    }

    /// AC2, measured: 2000 records and 2000 new backups in one run. Run it in a
    /// release build: `cargo test --release --bin lgp backup_names_2000 -- --ignored --nocapture`.
    #[test]
    #[ignore = "a timing, for a release build"]
    fn backup_names_2000_records_and_2000_backups() {
        let mut h = Harness::new();
        let mut st: Records<FileRecord> = Records::default();
        for i in 0..2000 {
            let held = Written { path: format!("/srv/held{i}"), backup: Some(format!("{GPP_BACKUP_DIR}/srv%held{i}")), ..Default::default() };
            st.items.insert(
                format!("K{i}"),
                crate::cse::gpp::Recorded {
                    gpo: "G".into(),
                    gpo_name: "G".into(),
                    kind: "File".into(),
                    name: format!("held{i}"),
                    seq: i,
                    tattoo: false,
                    pending: None,
                    record: FileRecord { target: format!("/srv/held{i}"), files: vec![held], dirs: vec![] },
                },
            );
        }
        h.state.cse_set("gpp-shortcuts", &st);
        let start = std::time::Instant::now();
        let mut held = HeldBackups::default();
        for i in 0..2000 {
            save_backup(&h.sys, held.get(&h.state), &format!("/srv/new{i}"), b"old").unwrap();
        }
        let took = start.elapsed();
        println!("2000 records, 2000 new backups: {took:?}");
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn gpmc_fixture() {
        let mut h = Harness::new();
        h.put("/var/tmp/acme/x.tmp", "x");
        h.put("/var/tmp/acme/keep.log", "k");
        serve(&h, &[("acme.conf", "conf\n"), ("b.conf", "b\n")]);
        let xml = include_str!("../../../../lgp-core/tests/fixtures/gpp/Files.xml");
        gpo(&mut h, "Linux Base", "Machine", FILE, xml);
        let r = h.run_with(&Files, Some(&ReadFrom("dc01.corp.example.com")), None);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        let o: Vec<_> = r.items.iter().map(|i| i.outcome).collect();
        assert_eq!(o, vec![ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Applied, ItemOutcome::Skipped]);
        assert_eq!(h.file("/etc/acme/acme.conf").as_deref(), Some("conf\n"));
        assert_eq!(mode(&h, "/etc/acme/acme.conf"), 0o444);
        assert_eq!(h.file("/var/lib/Acme/conf.d/b.conf").as_deref(), Some("b\n"));
        assert!(h.file("/var/tmp/acme/x.tmp").is_none() && h.file("/var/tmp/acme/keep.log").is_some());
        assert!(r.items[3].detail.as_deref().unwrap().contains("C:\\ProgramData"), "{:?}", r.items[3]);
        let smb: Vec<_> = h.fake.commands().into_iter().filter(|c| c.starts_with("smbclient")).collect();
        assert!(
            smb[0].starts_with("smbclient //dc01.corp.example.com/NETLOGON ") && smb[1].starts_with("smbclient //fs01.corp.example.com/deploy "),
            "{smb:?}"
        );
    }

    #[test]
    fn unc_paths() {
        let u = Unc::parse(r"\\srv\share\a\b\file.txt").unwrap();
        assert_eq!((u.server.as_str(), u.share.as_str(), u.dir.as_str(), u.mask.as_str()), ("srv", "share", "a\\b", "file.txt"));
        assert_eq!(Unc::parse("//srv/share/f").unwrap().dir, "");
        for bad in [r"C:\x", r"\\srv\share", r"\\srv\share\a;b", r"\\srv\share\..\x", r"\\srv\sh*re\x", "/srv/x"] {
            assert!(Unc::parse(bad).is_err(), "{bad}");
        }
    }
}
