//! Persistent agent state ([`STATE_FILE`]) and managed files.
//!
//! Every file a CSE writes is recorded with its owner and, if a file already
//! existed there, a backup of the original. When a policy stops applying the
//! CSE simply stops listing the file, and [`sync_files`] deletes it or restores
//! the original. This is how lgp avoids the "tattooing" problem: removing a
//! GPO really undoes it.
//!
//! `state.json` carries a format number ([`STATE_FORMAT`]): an older format is
//! migrated when it is read ([`migrate_state`]), a newer one is refused, and a
//! CSE record that does not read is an error, never a default ([`State::cse_get`]).

use crate::state_paths::{self, backup_names, backups_full, kept_full, kept_names, STATE_FILE};
use crate::sys::{write_atomic, Sys};
use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The format of `state.json` this lgp writes. A file without a format is 0 (every
/// 0.1.0 alpha). Changing what the file holds in a way an older lgp would misread
/// means a new format: bump this, add the step to [`migrate_state`], and add a
/// fixture of the old format under `crates/lgp/tests/fixtures/state/`. A CSE record
/// field changing type (a bool becoming a string, say) is such a change once a
/// release has written the current format; before that release it is still format 1.
/// So is any field added, here or in a CSE record: an older lgp of the same
/// format would read the file, drop the field it does not know when it saves,
/// and the newer one would then not undo what the field said (#112). The same
/// holds for `join::PENDING_BEFORE_FORMAT`.
pub const STATE_FORMAT: u32 = 1;

/// Brings a `state.json` value of format `from` to format `from + 1` (without its
/// `format` field, which [`read_versioned`] takes off and [`versioned_json`] writes).
fn migrate_state(from: u32, value: Value) -> Result<Value> {
    match from {
        // The alphas' file: format 1 holds the same fields.
        0 => Ok(value),
        _ => bail!("no migration from state format {from}"),
    }
}

/// The field that holds a record's format.
const FORMAT_FIELD: &str = "format";

/// A versioned record of a format newer than this lgp reads (a downgrade): typed,
/// so that a caller can tell it from a damaged file and say what to install.
#[derive(Debug)]
pub struct NewerFormat {
    pub path: String,
    pub found: u32,
    pub known: u32,
}

impl std::fmt::Display for NewerFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "{} is in format {}, written by a newer lgp; this lgp reads formats up to {}. It was left unchanged: install the newer lgp again",
            self.path, self.found, self.known
        )
    }
}

impl std::error::Error for NewerFormat {}

/// Reads a versioned JSON record in lgp's state folder (`path` names it in errors):
/// a record that is no JSON object is corrupt (#147); one without a `format`
/// field is format 0; one newer than `current` is
/// refused, so that an older lgp never rewrites what it cannot read (a downgrade
/// stops; installing the newer lgp again continues); an older one goes through
/// `migrate` one format at a time. Returns the record at `current`, without its
/// `format` field.
pub(crate) fn read_versioned(path: &str, bytes: &[u8], current: u32, migrate: fn(u32, Value) -> Result<Value>) -> Result<Value> {
    let mut value: Value = serde_json::from_slice(bytes).with_context(|| format!("corrupt {path}"))?;
    let Some(fields) = value.as_object_mut() else { bail!("corrupt {path}: it does not hold a JSON object") };
    let format = match fields.remove(FORMAT_FIELD) {
        None => 0,
        Some(f) => f.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| anyhow!("corrupt {path}: its format is {f}, not a number"))?,
    };
    if format > current {
        return Err(NewerFormat { path: path.to_owned(), found: format, known: current }.into());
    }
    for from in format..current {
        value = migrate(from, value).with_context(|| format!("cannot bring {path} from format {from} to {}", from + 1))?;
    }
    Ok(value)
}

/// `value` as pretty JSON with `"format": format` first: what [`read_versioned`] reads.
pub(crate) fn versioned_json<T: Serialize>(format: u32, value: &T) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Versioned<'a, T> {
        format: u32,
        #[serde(flatten)]
        value: &'a T,
    }
    Ok(serde_json::to_vec_pretty(&Versioned { format, value })?)
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    /// Managed files, keyed by absolute path.
    #[serde(default, deserialize_with = "files_by_path")]
    pub files: BTreeMap<String, ManagedFile>,
    /// Free-form per-CSE state (packages installed, original service states...).
    #[serde(default)]
    pub cse: BTreeMap<String, serde_json::Value>,
    /// The directories lgp created for a managed file (by its path), deepest
    /// first: removed with it when they are empty.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub made_dirs: BTreeMap<String, Vec<String>>,
    /// The records an extension failed on because they did not read (filled by
    /// [`crate::cse::run`] from [`UnreadableRecord`]; not saved): `lgp leave` counts
    /// them as not reverted, whatever they hold.
    #[serde(skip)]
    pub unreadable: BTreeSet<String>,
}

/// A record in `state.json` that does not read as its owner's type ([`State::cse_get`]):
/// typed, so that the engine and `lgp leave` know which record it is.
#[derive(Debug)]
pub struct UnreadableRecord {
    pub id: String,
    pub why: String,
}

impl std::fmt::Display for UnreadableRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "cannot read the record \"{}\" in {STATE_FILE} ({}): it was kept unchanged, and what needs it was not done (was it written by a newer lgp?)",
            self.id, self.why
        )
    }
}

impl std::error::Error for UnreadableRecord {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ManagedFileRecord", into = "ManagedFileRecord")]
pub struct ManagedFile {
    pub owner: String,
    /// Where the pre-existing original was saved, if there was one.
    pub backup: Option<String>,
    /// The original was this link (its text, exactly as `readlink` gave it,
    /// UTF-8 or not): releasing the file puts the same link back (#171, #190).
    /// The backup still holds what it pointed to, which `CseCtx::original`
    /// reads; a link that pointed to nothing has no backup. None for a regular
    /// file and in a record an older lgp wrote. `state.json` keeps the text in
    /// one of two fields (`ManagedFileRecord`).
    pub link: Option<std::path::PathBuf>,
}

/// A [`ManagedFile`] as `state.json` holds it: the link text that is UTF-8
/// (every real one) in `link`, as since #171, and any other in `link_bytes`, an
/// array of its bytes (#190). The two conversions below are the only way
/// between the two, so a record never holds both: the one it writes has
/// one, and one read with both is refused as corrupt.
#[derive(Serialize, Deserialize)]
struct ManagedFileRecord {
    owner: String,
    backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link_bytes: Option<Vec<u8>>,
}

impl From<ManagedFile> for ManagedFileRecord {
    fn from(m: ManagedFile) -> Self {
        use std::os::unix::ffi::OsStringExt;
        let (link, link_bytes) = match m.link.map(|l| l.into_os_string().into_string()) {
            None => (None, None),
            Some(Ok(text)) => (Some(text), None),
            Some(Err(raw)) => (None, Some(raw.into_vec())),
        };
        ManagedFileRecord { owner: m.owner, backup: m.backup, link, link_bytes }
    }
}

impl TryFrom<ManagedFileRecord> for ManagedFile {
    type Error = String;

    fn try_from(r: ManagedFileRecord) -> std::result::Result<Self, String> {
        use std::os::unix::ffi::OsStringExt;
        let link = match (r.link, r.link_bytes) {
            (Some(_), Some(_)) => return Err("it holds both link and link_bytes".to_owned()),
            (Some(text), None) => Some(text.into()),
            (None, Some(raw)) => Some(std::ffi::OsString::from_vec(raw).into()),
            (None, None) => None,
        };
        Ok(ManagedFile { owner: r.owner, backup: r.backup, link })
    }
}

/// Reads [`State::files`]: an error names the managed path whose record does
/// not read (the record itself does not hold it).
fn files_by_path<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<BTreeMap<String, ManagedFile>, D::Error> {
    BTreeMap::<String, ManagedFileRecord>::deserialize(d)?
        .into_iter()
        .map(|(path, r)| match ManagedFile::try_from(r) {
            Ok(m) => Ok((path, m)),
            Err(e) => Err(serde::de::Error::custom(format!("the record of {path}: {e}"))),
        })
        .collect()
}

impl State {
    /// Reads `state.json` (empty when there is none), migrated to [`STATE_FORMAT`].
    /// Fails on a file of a newer format, before anything is changed: every
    /// command that would change the system or rewrite the file loads it first.
    pub fn load(sys: &Sys) -> Result<State> {
        match sys.read_opt(STATE_FILE)? {
            None => Ok(State::default()),
            Some(b) => State::parse(&b),
        }
    }

    fn parse(bytes: &[u8]) -> Result<State> {
        let value = read_versioned(STATE_FILE, bytes, STATE_FORMAT, migrate_state)?;
        serde_json::from_value(value).with_context(|| format!("corrupt {STATE_FILE}"))
    }

    /// Writes `state.json` in [`STATE_FORMAT`] (an older file read by [`State::load`]
    /// is written in the current format from then on).
    pub fn save(&self, sys: &Sys) -> Result<()> {
        if sys.dry_run {
            return Ok(());
        }
        state_paths::create_dir(sys)?;
        write_atomic(&sys.path(STATE_FILE), &versioned_json(STATE_FORMAT, self)?, 0o600)
    }

    /// The record `id` (a CSE id or another owner's key), or `T::default()` when
    /// there is none. A record that does not read as `T` is an error, never a
    /// default, which would forget what the record says to undo. The caller
    /// fails before it sets the record, so the record stays as it is in the file
    /// and an lgp that can read it (the newer one that wrote it) still has it.
    pub fn cse_get<T: DeserializeOwned + Default>(&self, id: &str) -> Result<T> {
        match self.cse.get(id) {
            // cse_set removes a record that serializes to null: null is no record.
            None | Some(Value::Null) => Ok(T::default()),
            Some(v) => T::deserialize(v).map_err(|e| UnreadableRecord { id: id.to_owned(), why: e.to_string() }.into()),
        }
    }

    pub fn cse_set<T: Serialize>(&mut self, id: &str, value: &T) {
        match serde_json::to_value(value) {
            Ok(serde_json::Value::Null) => {
                self.cse.remove(id);
            }
            Ok(v) => {
                self.cse.insert(id.to_owned(), v);
            }
            Err(e) => log::error!("cannot serialize state for {id}: {e}"),
        }
    }

    pub fn owned_by(&self, owner: &str) -> Vec<String> {
        self.files.iter().filter(|(_, m)| m.owner == owner).map(|(p, _)| p.clone()).collect()
    }

    /// The users that `cse` (a user-scope CSE id) holds files or state for:
    /// user-scope owners are `<cse id>:<user>`.
    pub fn users_of(&self, cse: &str) -> BTreeSet<String> {
        let prefix = format!("{cse}:");
        let owners = self.files.values().map(|m| m.owner.as_str()).chain(self.cse.keys().map(String::as_str));
        owners.filter_map(|o| o.strip_prefix(&prefix)).filter(|u| !u.is_empty()).map(str::to_owned).collect()
    }

    /// Deletes the state file and the backup directory if it is empty (`lgp leave`
    /// once every managed file has been released). Honors dry-run. The kept
    /// folder goes only when empty too: its copies are the admin's to read and remove.
    pub fn delete(sys: &Sys) -> Result<()> {
        sys.remove_file(STATE_FILE)?;
        if !sys.dry_run {
            state_paths::remove_backup_dirs_if_empty(sys);
        }
        Ok(())
    }
}

/// Whether a CSE's state (`State::cse` value) still records something to undo. A CSE
/// saves its default struct after a full revert, so empty lists and maps, `None` and
/// plain options (booleans, numbers) do not count; a non-empty field does.
pub fn holds_records(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    let filled = |f: &Value| match f {
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    };
    match v {
        Value::Object(fields) => fields.values().any(filled),
        other => filled(other),
    }
}

/// A file a CSE wants to exist with exactly this content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredFile {
    pub path: String,
    pub content: Vec<u8>,
    pub mode: u32,
}

impl DesiredFile {
    pub fn new(path: impl Into<String>, content: impl Into<Vec<u8>>, mode: u32) -> Self {
        Self { path: path.into(), content: content.into(), mode }
    }
}

/// A CSE's `reload_pending` after `reloaded`, the command that makes a service read
/// the files lgp changed (a daemon-reload, a restart): `None` once it succeeded,
/// else why it failed, tried again at every refresh and by `lgp leave`. Never
/// empty, so that [`holds_records`] counts it: leave keeps the state that lets
/// a second `lgp leave` retry it, and names it.
pub fn reload_pending(reloaded: &Result<()>) -> Option<String> {
    let why = format!("{:#}", reloaded.as_ref().err()?);
    Some(if why.is_empty() { "the last reload failed".to_owned() } else { why })
}

/// Reads a `reload_pending` field: the reason, or the bool lgp saved before
/// it kept the reason (issue #43). `true` is pending, with no reason known.
pub fn read_reload_pending<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        Before(bool),
        Why(Option<String>),
    }
    Ok(match Saved::deserialize(d)? {
        Saved::Before(pending) => pending.then(|| "an earlier reload or restart failed".to_owned()),
        Saved::Why(why) => why.filter(|w| !w.is_empty()),
    })
}

/// A managed file as one read found it: its content, and the mode and owner
/// of the same open file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    content: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    /// The path was this link, which the read followed (its text, exactly):
    /// it goes back as the link, never as a file holding what it pointed to (#171).
    link: Option<std::path::PathBuf>,
    /// The link points to nothing: `link` is all there was. The content and
    /// mode are empty, the owner is the link's, and there is nothing to back up.
    dangling: bool,
}

/// Each file a sync touches, as it was before (`None`: there was none).
type Snapshot = BTreeMap<String, Option<Found>>;

/// The most a managed file (or its backup) may hold when lgp reads it.
pub const MAX_MANAGED: u64 = 16 << 20;

/// The mode a file is put back with from a snapshot or a backup: never set-uid,
/// set-gid or sticky, and never writable by group or others. Whoever owned the
/// file may have chosen its mode; lgp writes it back as root.
fn restorable(mode: u32) -> u32 {
    mode & 0o777 & !0o022
}

/// The user and group lgp runs as: the owner a file it writes gets.
fn running_as() -> (u32, u32) {
    // SAFETY: geteuid and getegid have no preconditions.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// A managed file's content, mode and owner, read through one descriptor: not
/// blocking on a fifo, a regular file only, and at most [`MAX_MANAGED`]
/// bytes. A user owns their environment file (`/etc/lgp/user-environment/<uid>.sh`);
/// a whole-file read let them make root allocate whatever size they gave it
/// (`truncate -s 1G`: 2.1 GB at the peak). The last part of the path is opened
/// without following a link; a link is then followed only when it belongs to
/// the user lgp runs as: managed paths are in folders only root can write to, so
/// root put it there (Fedora's `/etc/issue -> ../usr/lib/issue`), and writing the
/// file replaces the link with a regular file. A link anyone else owns is refused.
/// A followed link's text is kept in [`Found::link`].
fn read_managed(sys: &Sys, path: &str) -> Result<Option<Found>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let real = sys.path(path);
    let open = |follow: bool| {
        let flags = libc::O_NONBLOCK | libc::O_NOCTTY | if follow { 0 } else { libc::O_NOFOLLOW };
        std::fs::OpenOptions::new().read(true).custom_flags(flags).open(&real)
    };
    let mut link = None;
    let opened = match open(false) {
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => match std::fs::symlink_metadata(&real) {
            Ok(l) if l.file_type().is_symlink() && l.uid() == running_as().0 => {
                let text = std::fs::read_link(&real).with_context(|| format!("cannot read the link {}", real.display()))?;
                match open(true) {
                    // A dangling link is still what was there: it goes back as it was (#171).
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(Some(Found { content: Vec::new(), mode: 0, uid: l.uid(), gid: l.gid(), link: Some(text), dangling: true }));
                    }
                    other => {
                        link = Some(text);
                        other
                    }
                }
            }
            Ok(l) if l.file_type().is_symlink() => bail!("{} is a link that uid {} made; lgp follows only its own", real.display(), l.uid()),
            _ => Err(e),
        },
        other => other,
    };
    let file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", real.display())),
    };
    let m = file.metadata().with_context(|| format!("cannot stat {}", real.display()))?;
    let too_big = || anyhow!("{} is larger than {} MiB, more than lgp reads of a file it manages", real.display(), MAX_MANAGED >> 20);
    if !m.is_file() {
        bail!("{} is not a regular file; lgp manages only regular files", real.display());
    }
    if m.len() > MAX_MANAGED {
        return Err(too_big());
    }
    let mut content = Vec::new();
    file.take(MAX_MANAGED + 1).read_to_end(&mut content).with_context(|| format!("cannot read {}", real.display()))?;
    if content.len() as u64 > MAX_MANAGED {
        return Err(too_big());
    }
    Ok(Some(Found { content, mode: m.mode() & 0o7777, uid: m.uid(), gid: m.gid(), link, dangling: false }))
}

/// Makes the files owned by `owner` exactly `desired`: writes what changed,
/// removes or restores what is no longer wanted, then runs `validate`. If any
/// step fails, every touched file is put back as it was read (see [`put_back`]).
/// Each file is read once: what is written is decided from that same read.
/// Returns whether anything changed; describes each change in `changes`.
pub fn sync_files(
    sys: &Sys,
    state: &mut State,
    owner: &str,
    desired: &[DesiredFile],
    changes: &mut Vec<String>,
    validate: Option<&dyn Fn() -> Result<()>>,
) -> Result<bool> {
    for d in desired {
        if let Some(m) = state.files.get(&d.path) {
            if m.owner != owner {
                bail!("{} is already managed by {}", d.path, m.owner);
            }
        }
    }
    let previously = state.owned_by(owner);
    let affected: BTreeSet<String> = desired.iter().map(|d| d.path.clone()).chain(previously.iter().cloned()).collect();
    let mut snapshot = Snapshot::new();
    for p in &affected {
        snapshot.insert(p.clone(), read_managed(sys, p)?);
    }
    let files_before = state.files.clone();
    let dirs_before = state.made_dirs.clone();

    let mut progress = Progress::default();
    let result = apply_files(sys, state, owner, desired, &previously, &snapshot, &mut progress).and_then(|changed| {
        if changed {
            if let Some(v) = validate {
                v()?;
            }
        }
        Ok(changed)
    });

    match result {
        Ok(changed) => {
            // Only now that the sync holds: a failure gives the record back, and it names these.
            for b in &progress.released_backups {
                let _ = std::fs::remove_file(sys.path(b));
            }
            changes.extend(progress.changes);
            Ok(changed)
        }
        Err(e) => {
            let mut not_put_back = Vec::new();
            if !sys.dry_run {
                let mut keep = BTreeSet::new();
                for (p, why) in put_back(sys, &snapshot, &progress.touched) {
                    let Some(Some(f)) = snapshot.get(&p) else {
                        // A file the sync made and could not remove: a later sync would take it for an original.
                        not_put_back.push(format!("{p} ({why:#}; it was not there before this sync and still holds what lgp wrote)"));
                        continue;
                    };
                    if let Some(link) = f.link.as_ref().filter(|_| f.dangling) {
                        // Its text is all it held: naming it is what keeping a copy would give.
                        not_put_back.push(format!("{p} ({why:#}; it was the link to {}, which pointed to nothing)", link.display()));
                        continue;
                    }
                    let taken = state.files.get(&p).filter(|_| !files_before.contains_key(&p)).and_then(|m| m.backup.clone());
                    let kept = match (keep_copy(sys, &p, f), taken) {
                        (Ok(k), _) => format!("its content before this sync is in {k}"),
                        (Err(k), Some(b)) => match set_aside(sys, &p, &b) {
                            Ok(aside) => format!("its content before this sync is in {aside}"),
                            Err(a) => {
                                // The only copy left: kept. A later backup takes another name (#170).
                                keep.insert(b.clone());
                                format!("its content before this sync is in {b} ({k:#}; {a:#})")
                            }
                        },
                        (Err(k), None) => format!("its content before this sync could not be kept: {k:#}"),
                    };
                    not_put_back.push(format!("{p} ({why:#}; {kept})"));
                }
                // Drop backups taken during this failed attempt, but the only
                // copy of what a file not put back had.
                for (p, m) in &state.files {
                    if !files_before.contains_key(p) {
                        if let Some(b) = m.backup.as_ref().filter(|b| !keep.contains(*b)) {
                            let _ = std::fs::remove_file(sys.path(b));
                        }
                    }
                }
            }
            state.files = files_before;
            state.made_dirs = dirs_before;
            if not_put_back.is_empty() {
                Err(e)
            } else {
                Err(e.context(format!("could not put back, after a failed sync, {}", not_put_back.join(", "))))
            }
        }
    }
}

/// Saves `f`, what a failed sync read at `path` and could not write back, in
/// the kept folder ([`kept_names`]) at a name nothing there has yet, so that no later sync replaces
/// it with lgp's content. Returns that name.
fn keep_copy(sys: &Sys, path: &str, f: &Found) -> Result<String> {
    let name = kept_names(sys, path)?.find(|n| std::fs::symlink_metadata(sys.path(n)).is_err()).ok_or_else(|| kept_full(path))?;
    write_atomic(&sys.path(&name), &f.content, restorable(f.mode))?;
    Ok(name)
}

/// Moves `backup`, which a failed sync took of `path`, into the kept folder: once
/// the sync is undone `path` is not managed and no record names `backup`, and
/// the kept folder is where the admin finds what lgp could not put back. A hard
/// link, which takes no room on a full disk where
/// [`keep_copy`] fails, and never replaces what has a name already nor follows
/// a link there. Returns the new name.
fn set_aside(sys: &Sys, path: &str, backup: &str) -> Result<String> {
    for aside in kept_names(sys, path)? {
        match std::fs::hard_link(sys.path(backup), sys.path(&aside)) {
            Ok(()) => {
                let _ = std::fs::remove_file(sys.path(backup));
                return Ok(aside);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("cannot link {backup} to {aside}")),
        }
    }
    Err(kept_full(path))
}

/// Puts the files a failed sync changed (`touched`) back as `snapshot` read
/// them, best effort: content as it was, but the mode through [`restorable`]:
/// lgp wrote them. A file the sync did not change is left as it is. A file
/// someone other than lgp's user owned (a user's environment file is theirs)
/// goes back with that owner, given before it takes its name. A file that
/// cannot be written back (lgp is not root and cannot give the owner, a full
/// disk) is left as the sync made it, never removed: returned, with why. So is
/// a file the sync made that cannot be removed. A path that was a link goes
/// back as that link ([`relink`]), not as a file holding what it pointed to.
fn put_back(sys: &Sys, snapshot: &Snapshot, touched: &BTreeSet<String>) -> Vec<(String, anyhow::Error)> {
    let mut failed = Vec::new();
    for p in touched {
        let Some(found) = snapshot.get(p) else { continue };
        let real = sys.path(p);
        let Some(f) = found else {
            match std::fs::remove_file(&real) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    failed.push((p.clone(), anyhow::Error::new(e).context(format!("cannot remove {}", real.display()))));
                }
                _ => {}
            }
            continue;
        };
        let put = match &f.link {
            // putback-symlink AC1: the link lgp's user made, not its target's content.
            Some(link) => relink(&real, link),
            None => crate::sys::write_atomic_as(&real, &f.content, restorable(f.mode), Some((f.uid, f.gid)).filter(|&o| o != running_as())),
        };
        if let Err(e) = put {
            failed.push((p.clone(), e));
        }
    }
    failed
}

/// The most temporary names [`relink`] tries.
const RELINK_TRIES: usize = 100;

/// Makes `real` the link `link` (its text, exactly as it was) again. Through a
/// temporary name next to `real`, renamed over it: at every moment the path
/// is the file lgp wrote or the link, never missing, and nothing is written
/// through the link (its target, maybe missing, is not touched or made). A
/// temporary name something already has may be the admin's: passed over,
/// never removed (putback-symlink AC5).
fn relink(real: &std::path::Path, link: &std::path::Path) -> Result<()> {
    let dir = real.parent().context("path has no parent")?;
    let name = real.file_name().context("path has no file name")?.to_string_lossy();
    for i in 0..RELINK_TRIES {
        let tmp = dir.join(format!(".{name}.lgp-link{i}"));
        match std::os::unix::fs::symlink(link, &tmp) {
            Ok(()) => {
                // The file at `real` took the original link's SELinux label when lgp
                // wrote it: the link gets it back, else the policy's (best effort).
                let labelled = crate::sys::copy_selinux_label(real, &tmp);
                if let Err(e) = std::fs::rename(&tmp, real) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e).with_context(|| format!("cannot put the link {} -> {} back", real.display(), link.display()));
                }
                if !labelled {
                    crate::sys::restore_selinux_label(real);
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("cannot make the link {} -> {}", tmp.display(), link.display())),
        }
    }
    bail!("cannot put the link {} -> {} back: the {RELINK_TRIES} temporary names next to it are all taken", real.display(), link.display())
}

/// What [`apply_files`] has done so far, filled as each change lands rather
/// than returned at the end: a failure part way must still say which files to
/// put back, and only those (a file it did not change keeps its mode, owner and
/// inode).
#[derive(Default)]
struct Progress {
    changes: Vec<String>,
    touched: BTreeSet<String>,
    /// The backups of the originals released files got back: deleted only once
    /// the sync succeeds. A failed sync gives back the records that name them.
    released_backups: Vec<String>,
}

fn apply_files(
    sys: &Sys,
    state: &mut State,
    owner: &str,
    desired: &[DesiredFile],
    previously: &[String],
    snapshot: &Snapshot,
    progress: &mut Progress,
) -> Result<bool> {
    let mut changed = false;
    for d in desired {
        if write_managed(sys, state, owner, d, snapshot.get(&d.path).and_then(Option::as_ref))? {
            progress.touched.insert(d.path.clone());
            changed = true;
            progress.changes.push(format!("wrote {}", d.path));
        }
    }
    for p in previously {
        if !desired.iter().any(|d| &d.path == p) {
            let released = release(sys, state, p, &mut progress.released_backups)?;
            // Only a release that wrote is put back (#169): rewriting a file
            // it left would give it a new inode and the snapshot's mode.
            if released.wrote() {
                progress.touched.insert(p.clone());
            }
            changed = true;
            progress.changes.push(released.describe(p));
        }
    }
    Ok(changed)
}

/// Writes `d` unless `current` (the file as the sync's snapshot read it) is it.
fn write_managed(sys: &Sys, state: &mut State, owner: &str, d: &DesiredFile, current: Option<&Found>) -> Result<bool> {
    if !state.files.contains_key(&d.path) {
        let backup = match current {
            Some(f) if !f.dangling => Some(save_backup(sys, state, &d.path, f)?),
            _ => None,
        };
        let link = current.and_then(|f| f.link.clone());
        state.files.insert(d.path.clone(), ManagedFile { owner: owner.to_owned(), backup, link });
        // The directories writing it creates: removed with it.
        let mut made = Vec::new();
        let mut dir = std::path::Path::new(&d.path).parent();
        while let Some(p) = dir.filter(|p| p.parent().is_some() && !sys.path(p).exists()) {
            made.push(p.to_string_lossy().into_owned());
            dir = p.parent();
        }
        if !made.is_empty() {
            state.made_dirs.insert(d.path.clone(), made);
        }
    }
    if current.is_some_and(|f| !f.dangling && f.content == d.content && f.mode == d.mode) {
        return Ok(false);
    }
    if !sys.dry_run {
        write_atomic(&sys.path(&d.path), &d.content, d.mode)?;
    }
    Ok(true)
}

/// Saves `f`, the original of the managed file `path`, with its owner and its
/// [`restorable`] mode, which [`restore`] reads back from it, at the first of its [`backup_names`] that [`create_backup`] finds
/// free, skipping every name a record names. Two paths can share the first
/// name (`/etc/a/b` and `/etc/a%b`, #170), and the gpp backup folder has one.
/// Returns the name, which the record keeps: readers never rebuild it.
fn save_backup(sys: &Sys, state: &State, path: &str, f: &Found) -> Result<String> {
    let recorded = |n: &str| state.files.values().any(|m| m.backup.as_deref() == Some(n));
    let name = create_backup(sys, path, backup_names(path)?, recorded, &f.content, restorable(f.mode))?.ok_or_else(|| backups_full(path))?;
    if !sys.dry_run && (f.uid, f.gid) != running_as() {
        // Of the file itself, never through a link. Without it the original would come
        // back as lgp's own, so a sync that cannot keep the owner changes nothing.
        if let Err(e) = std::os::unix::fs::lchown(sys.path(&name), Some(f.uid), Some(f.gid)) {
            let _ = std::fs::remove_file(sys.path(&name));
            return Err(e).with_context(|| format!("cannot give {name}, the backup of {path}, its owner {}:{}", f.uid, f.gid));
        }
    }
    Ok(name)
}

/// Makes the backup of `path`, holding `content` with `mode`, at the first of
/// `names` that is free: nothing (a file, a folder, a link, dangling or not)
/// has the name, and `recorded` says no record names it (its backup may have
/// gone missing, and another path may share the name). The folder of the first
/// name is made first. The file is made new (`O_EXCL|O_NOFOLLOW`, so not
/// through a link) and written through that handle, so even a race never
/// replaces what another backup holds; a failed write removes it. A dry run
/// picks the name and writes nothing. Returns the name, or `None` when every
/// one is taken. lgp's own backups and those of GPP Files both pick their
/// names here, each from its own sequence.
pub(crate) fn create_backup(
    sys: &Sys,
    path: &str,
    names: impl IntoIterator<Item = String>,
    recorded: impl Fn(&str) -> bool,
    content: &[u8],
    mode: u32,
) -> Result<Option<String>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut names = names.into_iter().peekable();
    if !sys.dry_run {
        // Made once, with its own error: a file or a dangling link there is not a taken name.
        if let Some(dir) = names.peek().and_then(|first| sys.path(first).parent().map(|d| d.to_path_buf())) {
            std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
    }
    for name in names {
        let real = sys.path(&name);
        if recorded(&name) || std::fs::symlink_metadata(&real).is_ok() {
            continue;
        }
        if sys.dry_run {
            return Ok(Some(name));
        }
        let file = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&real) {
            Ok(file) => file,
            // Only the file's own create says the name is taken (a race).
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot create the backup of {path} at {}", real.display())),
        };
        write_backup(file, &real, content, mode).with_context(|| format!("cannot write the backup of {path} at {}", real.display()))?;
        return Ok(Some(name));
    }
    Ok(None)
}

/// Writes `content` and `mode` into `file`, just made at `real`; a failed
/// write removes it.
fn write_backup(mut file: std::fs::File, real: &std::path::Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let written = file.set_permissions(std::fs::Permissions::from_mode(mode)).and_then(|()| file.write_all(content)).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(real);
    }
    written
}

/// What releasing a file did to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Released {
    /// The original was written back from its backup.
    Restored,
    /// There was no original: lgp deleted the file.
    Removed,
    /// Nothing was written: the backup is missing (the file stays as it is),
    /// or there was no original and the file is already gone.
    Left { backup_missing: bool },
}

impl Released {
    /// Whether the release wrote `path`: only then does a failed sync put it back.
    fn wrote(self) -> bool {
        !matches!(self, Released::Left { .. })
    }

    /// The change line for `path`.
    fn describe(self, path: &str) -> String {
        match self {
            Released::Restored => format!("restored original {path}"),
            Released::Removed => format!("removed {path}"),
            Released::Left { backup_missing: true } => format!("left {path} as it is: its backup is missing"),
            Released::Left { backup_missing: false } => format!("{path} was already gone"),
        }
    }
}

/// Stops managing `path`: restores the original if there was one, otherwise
/// deletes the file. A restored original's backup goes into `restored_from`,
/// for the caller to delete once it holds. A dry run reads what a real run
/// would (the backup, the file) and returns the same outcome, writing nothing.
fn release(sys: &Sys, state: &mut State, path: &str, restored_from: &mut Vec<String>) -> Result<Released> {
    let Some(m) = state.files.remove(path) else { return Ok(Released::Left { backup_missing: false }) };
    let made = state.made_dirs.remove(path).unwrap_or_default();
    let released = restore(sys, path, m, restored_from)?;
    // The folders it was the first file in, or inherited as heir (even a file
    // whose backup is missing may hold them), go when empty; a restored file
    // is back in them.
    if !sys.dry_run && released != Released::Restored {
        remove_made_dirs(sys, state, &made);
    }
    Ok(released)
}

/// Removes the directories lgp created for a released file (`made`, deepest
/// first) while they are empty. Only the first file written into a new
/// directory records it, so a directory that still holds another file lgp
/// manages passes to that file, and the last one out removes it. A directory
/// that holds only files lgp did not write stays, and lgp forgets it.
fn remove_made_dirs(sys: &Sys, state: &mut State, made: &[String]) {
    for (i, d) in made.iter().enumerate() {
        match std::fs::remove_dir(sys.path(d)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                let inside = format!("{d}/");
                if let Some(heir) = state.files.keys().find(|p| p.starts_with(&inside)).cloned() {
                    let dirs = state.made_dirs.entry(heir).or_default();
                    dirs.extend(made[i..].iter().cloned());
                    dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
                    dirs.dedup();
                }
                return;
            }
        }
    }
}

/// The backup `b` as [`read_managed`] reads it, but a dangling link there is
/// no backup: it has no content to restore, so it counts as missing.
fn read_backup(sys: &Sys, b: &str) -> Result<Option<Found>> {
    Ok(read_managed(sys, b)?.filter(|f| !f.dangling))
}

/// Puts `path` back as it was before lgp: the link it was, its original from
/// the backup, or no file. In a dry run, only reads what decides the outcome.
fn restore(sys: &Sys, path: &str, m: ManagedFile, restored_from: &mut Vec<String>) -> Result<Released> {
    let real = sys.path(path);
    if let Some(link) = m.link {
        // putback-symlink AC2, AC4: the link text is the original, so a missing
        // backup (or target) does not stop it; the backup only copies the target.
        if !sys.dry_run {
            relink(&real, &link)?;
            restored_from.extend(m.backup);
        }
        return Ok(Released::Restored);
    }
    match m.backup {
        Some(b) => match read_backup(sys, &b)? {
            Some(_) if sys.dry_run => Ok(Released::Restored),
            Some(f) => {
                // The backup has the original's owner (#152); one an lgp before that made is lgp's own.
                crate::sys::write_atomic_as(&real, &f.content, restorable(f.mode), Some((f.uid, f.gid)).filter(|&o| o != running_as()))?;
                restored_from.push(b);
                Ok(Released::Restored)
            }
            None => {
                log::warn!("backup of {path} is missing; leaving the current file");
                Ok(Released::Left { backup_missing: true })
            }
        },
        None if sys.dry_run => match std::fs::symlink_metadata(&real) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Released::Left { backup_missing: false }),
            _ => Ok(Released::Removed),
        },
        None => match std::fs::remove_file(&real) {
            Ok(()) => Ok(Released::Removed),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Released::Left { backup_missing: false }),
            Err(e) => Err(e).with_context(|| format!("cannot remove {}", real.display())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The folders state_paths keeps to itself, spelled out for the tests.
    const BACKUP_DIR: &str = "/var/lib/lgp/backup";
    const KEPT_DIR: &str = "/var/lib/lgp/kept";
    use crate::state_paths::backup_file;
    use crate::sys::testing;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// A state.json as 0.1.0-alpha.8 wrote it: files, several CSEs' records, made_dirs.
    /// Its `reload_pending` and `restart_pending` are the alphas' bools: a later
    /// change of those fields must still read them (the engine's AC1 test checks).
    const ALPHA8: &str = include_str!("../tests/fixtures/state/alpha8-state.json");

    /// iface-state-version AC1: the alpha's file (format 0) loads, and saving it
    /// writes the same content with `"format": 1` first.
    #[test]
    fn state_version_ac1_an_alpha8_state_loads_and_saves_as_format_1() {
        let (_d, sys, _) = testing::sys();
        sys.write_file(STATE_FILE, ALPHA8.as_bytes(), 0o600).unwrap();
        let st = State::load(&sys).unwrap();
        // The fixture is what the alpha's serializer wrote: no format field, this layout.
        assert_eq!(serde_json::to_string_pretty(&st).unwrap(), ALPHA8.trim_end(), "the fixture is not as an alpha wrote it");
        assert_eq!(st.files.len(), 9);
        assert_eq!(st.cse.len(), 10);
        assert_eq!(st.made_dirs.len(), 1);

        st.save(&sys).unwrap();
        let saved = std::fs::read_to_string(sys.path(STATE_FILE)).unwrap();
        assert_eq!(saved, ALPHA8.trim_end().replacen("{\n", "{\n  \"format\": 1,\n", 1));
        // And it reads back the same.
        let again = State::load(&sys).unwrap();
        assert_eq!(serde_json::to_value(&again).unwrap(), serde_json::to_value(&st).unwrap());
    }

    /// iface-state-version AC2: a format newer than this lgp's is refused with
    /// both numbers named; nothing is migrated or defaulted.
    #[test]
    fn state_version_ac2_a_newer_format_is_refused_naming_both_formats() {
        let (_d, sys, _) = testing::sys();
        let newer = ALPHA8.replacen("{\n", "{\n  \"format\": 2,\n", 1);
        sys.write_file(STATE_FILE, newer.as_bytes(), 0o600).unwrap();
        let e = format!("{:#}", State::load(&sys).unwrap_err());
        assert!(e.contains("format 2") && e.contains("up to 1") && e.contains(STATE_FILE), "{e}");
        assert_eq!(std::fs::read_to_string(sys.path(STATE_FILE)).unwrap(), newer);

        for bad in [r#"{"format": "1"}"#, r#"{"format": -1}"#, r#"{"format": 4294967296}"#] {
            let e = format!("{:#}", State::parse(bad.as_bytes()).unwrap_err());
            assert!(e.contains("corrupt") && e.contains("not a number"), "{bad}: {e}");
        }
        assert!(State::parse(br#"{"format": 1}"#).unwrap().cse.is_empty());
    }

    /// iface-state-version scope 4: each step runs once, oldest first, and an
    /// unknown step fails. The pattern for the next format bump.
    #[test]
    fn state_version_migrations_run_one_format_at_a_time() {
        fn step(from: u32, mut v: Value) -> Result<Value> {
            v.as_object_mut().unwrap().entry("steps").or_insert(json!([])).as_array_mut().unwrap().push(json!(from));
            if from == 2 {
                bail!("no step from 2");
            }
            Ok(v)
        }
        let read = |text: &str, current| read_versioned("test.json", text.as_bytes(), current, step);
        assert_eq!(read("{}", 2).unwrap(), json!({"steps": [0, 1]}));
        assert_eq!(read(r#"{"format": 1, "a": 1}"#, 2).unwrap(), json!({"a": 1, "steps": [1]}));
        assert_eq!(read(r#"{"format": 2, "a": 1}"#, 2).unwrap(), json!({"a": 1}), "current: no step, format field taken off");
        let e = format!("{:#}", read("{}", 3).unwrap_err());
        assert!(e.contains("cannot bring test.json from format 2 to 3"), "{e}");
        // The state's own step 0 -> 1 changes nothing.
        let alpha: Value = serde_json::from_str(ALPHA8).unwrap();
        assert_eq!(migrate_state(0, alpha.clone()).unwrap(), alpha);
        assert!(migrate_state(STATE_FORMAT, alpha).is_err());
    }

    /// #112: a field this lgp does not know is gone from what it saves, so a
    /// release that adds one raises [`STATE_FORMAT`] (docs/COMPATIBILITY.md,
    /// "Semver rules"): an lgp that does not know the field then refuses the
    /// file. The fields of format 1 are pinned here.
    #[test]
    fn state_version_an_added_field_needs_a_new_format() {
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let later = json!({
            "format": STATE_FORMAT,
            "files": {"/etc/motd": {"owner": "messages", "backup": "/var/lib/lgp/backup/motd", "link": "../run/motd", "added": 1}},
            "cse": {},
            "made_dirs": {"/etc/motd": ["/etc/x"]},
            "added": 1,
        });
        let st = State::parse(later.to_string().as_bytes()).unwrap();
        let saved: Value = serde_json::from_slice(&versioned_json(STATE_FORMAT, &st).unwrap()).unwrap();
        let why = "a field added to state.json or taken from it needs a new STATE_FORMAT, its migration and its fixture";
        assert_eq!((STATE_FORMAT, keys(&saved)), (1, ["cse", "files", "format", "made_dirs"].map(str::to_owned).to_vec()), "{why}");
        assert_eq!(keys(&saved["files"]["/etc/motd"]), ["backup", "link", "owner"], "{why}");
        let newer = later.to_string().replacen(&format!("\"format\":{STATE_FORMAT}"), &format!("\"format\":{}", STATE_FORMAT + 1), 1);
        assert!(State::parse(newer.as_bytes()).unwrap_err().downcast_ref::<NewerFormat>().is_some());
    }

    /// iface-state-version AC3: a record that does not read as the CSE's type is
    /// an error naming it, never a default, and a save keeps it as it was.
    #[test]
    fn state_version_ac3_an_unreadable_record_is_an_error_and_is_kept() {
        #[derive(Debug, Default, PartialEq, Deserialize)]
        struct Pkg {
            #[serde(default)]
            installed_by_lgp: Vec<String>,
        }
        let (_d, sys, _) = testing::sys();
        let mut st = State::default();
        let newer = json!({"installed_by_lgp": {"htop": {"version": "3"}}, "kept": [1, 2.5, null]});
        st.cse.insert("packages".into(), newer.clone());
        st.cse.insert("other".into(), json!({"installed_by_lgp": ["htop"]}));
        let e = format!("{:#}", st.cse_get::<Pkg>("packages").unwrap_err());
        assert!(e.contains("\"packages\"") && e.contains(STATE_FILE) && e.contains("kept unchanged"), "{e}");
        assert_eq!(st.cse_get::<Pkg>("other").unwrap().installed_by_lgp, ["htop"]);
        assert_eq!(st.cse_get::<Pkg>("none").unwrap(), Pkg::default());
        st.cse.insert("null".into(), Value::Null);
        assert_eq!(st.cse_get::<Pkg>("null").unwrap(), Pkg::default());

        st.save(&sys).unwrap();
        assert_eq!(State::load(&sys).unwrap().cse["packages"], newer);
    }

    /// harden-root-writes AC2 (review of e5595a3): a managed file was read whole
    /// by path, so a user's own environment file made sparse at 1 GB made root
    /// allocate 2.1 GB. Now it is read bounded through one descriptor: too big
    /// or a fifo fails the sync (quickly) and changes nothing.
    #[test]
    fn a_managed_file_is_read_bounded_and_only_when_regular() {
        let (_d, sys, _) = testing::sys();
        let path = "/etc/lgp/user-environment/1500.sh";
        let want = [DesiredFile::new(path, "export A='1'\n", 0o600)];
        let mut st = State::default();
        let mut ch = Vec::new();
        sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, None).unwrap();

        let real = sys.path(path);
        std::fs::File::options().write(true).open(&real).unwrap().set_len(1 << 30).unwrap();
        let started = std::time::Instant::now();
        let err = format!("{:#}", sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, None).unwrap_err());
        assert!(err.contains("is larger than 16 MiB"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(std::fs::metadata(&real).unwrap().len(), 1 << 30, "left as it was");

        std::fs::remove_file(&real).unwrap();
        std::fs::write(sys.path("/etc/lgp/other"), "x").unwrap();
        // A symlink root put there is read through, and replaced by the file (review of de67f9b).
        std::os::unix::fs::symlink(sys.path("/etc/lgp/other"), &real).unwrap();
        sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, None).unwrap();
        assert!(std::fs::symlink_metadata(&real).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "export A='1'\n");

        std::fs::remove_file(&real).unwrap();
        let c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str())).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = format!("{:#}", sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, None).unwrap_err());
        assert!(err.contains("is not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(sys.path("/etc/lgp/other")).unwrap(), "x");
    }

    #[test]
    fn a_directory_made_for_a_file_goes_with_it_when_empty() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc/security")).unwrap();
        let mut st = State::default();
        let mut ch = Vec::new();
        let want = vec![DesiredFile::new("/etc/security/pwquality.conf.d/90-lgp.conf", "minlen = 14\n", 0o644)];
        sync_files(&sys, &mut st, "pwquality", &want, &mut ch, None).unwrap();
        assert!(sys.path("/etc/security/pwquality.conf.d/90-lgp.conf").exists());
        sync_files(&sys, &mut st, "pwquality", &[], &mut ch, None).unwrap();
        assert!(!sys.path("/etc/security/pwquality.conf.d").exists());
        assert!(sys.path("/etc/security").exists(), "it was there before");
        assert!(st.made_dirs.is_empty());

        // Not removed if something else is in it, nor if it was there before.
        sync_files(&sys, &mut st, "pwquality", &want, &mut ch, None).unwrap();
        std::fs::write(sys.path("/etc/security/pwquality.conf.d/50-admin.conf"), "x").unwrap();
        sync_files(&sys, &mut st, "pwquality", &[], &mut ch, None).unwrap();
        assert!(sys.path("/etc/security/pwquality.conf.d/50-admin.conf").exists());
        sync_files(&sys, &mut st, "pwquality", &want, &mut ch, None).unwrap();
        std::fs::remove_file(sys.path("/etc/security/pwquality.conf.d/50-admin.conf")).unwrap();
        sync_files(&sys, &mut st, "pwquality", &[], &mut ch, None).unwrap();
        assert!(sys.path("/etc/security/pwquality.conf.d").exists());
    }

    #[test]
    fn a_directory_made_for_several_files_goes_with_the_last_one() {
        // Only the first file written into a new directory records it; files are
        // released in path order, so the recorder is not the last one out.
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/usr/local/share")).unwrap();
        let mut st = State::default();
        let mut ch = Vec::new();
        let file = |n: &str| DesiredFile::new(format!("/usr/local/share/ca-certificates/lgp/{n}.crt"), n, 0o644);
        let dir = "/usr/local/share/ca-certificates/lgp";
        // Leave releases every file at once.
        sync_files(&sys, &mut st, "roots", &[file("a"), file("b"), file("c")], &mut ch, None).unwrap();
        assert_eq!(st.made_dirs.len(), 1, "{:?}", st.made_dirs);
        sync_files(&sys, &mut st, "roots", &[], &mut ch, None).unwrap();
        assert!(!sys.path(dir).exists());
        assert!(!sys.path("/usr/local/share/ca-certificates").exists());
        assert!(sys.path("/usr/local/share").exists(), "it was there before");
        assert!(st.made_dirs.is_empty(), "{:?}", st.made_dirs);

        // One at a time, the recorder first, while another file comes in.
        sync_files(&sys, &mut st, "roots", &[file("a"), file("b")], &mut ch, None).unwrap();
        sync_files(&sys, &mut st, "roots", &[file("b"), file("c")], &mut ch, None).unwrap();
        sync_files(&sys, &mut st, "roots", &[file("c")], &mut ch, None).unwrap();
        assert!(sys.path(dir).exists());
        sync_files(&sys, &mut st, "roots", &[], &mut ch, None).unwrap();
        assert!(!sys.path("/usr/local/share/ca-certificates").exists());
        assert!(st.made_dirs.is_empty(), "{:?}", st.made_dirs);

        // A file lgp did not write keeps the directory, and lgp forgets it.
        sync_files(&sys, &mut st, "roots", &[file("a"), file("b")], &mut ch, None).unwrap();
        std::fs::write(sys.path(format!("{dir}/admin.crt")), "admin").unwrap();
        sync_files(&sys, &mut st, "roots", &[], &mut ch, None).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(format!("{dir}/admin.crt"))).unwrap(), "admin");
        assert!(!sys.path(format!("{dir}/a.crt")).exists() && !sys.path(format!("{dir}/b.crt")).exists());
        assert!(st.made_dirs.is_empty(), "{:?}", st.made_dirs);
    }

    #[test]
    fn writes_restores_and_removes() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/motd"), b"original\n").unwrap();
        let mut st = State::default();
        let mut ch = Vec::new();

        let want = vec![DesiredFile::new("/etc/motd", "policy\n", 0o644), DesiredFile::new("/etc/new.conf", "x", 0o600)];
        assert!(sync_files(&sys, &mut st, "messages", &want, &mut ch, None).unwrap());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "policy\n");
        assert_eq!(std::fs::metadata(sys.path("/etc/new.conf")).unwrap().permissions().mode() & 0o777, 0o600);

        // Idempotent.
        assert!(!sync_files(&sys, &mut st, "messages", &want, &mut ch, None).unwrap());

        // Policy removed: original back, new file gone, backup cleaned up.
        assert!(sync_files(&sys, &mut st, "messages", &[], &mut ch, None).unwrap());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "original\n");
        assert!(!sys.path("/etc/new.conf").exists());
        assert!(st.files.is_empty());
        assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).unwrap().next().is_none());
    }

    #[test]
    fn cse_records_left_after_a_revert() {
        use serde_json::json;
        // What the CSEs save once everything is reverted.
        for empty in [json!({"installed_by_lgp": [], "uninstall_when_removed": true}), json!({"original": {}}), json!({"ruleset": null}), json!(null)] {
            assert!(!holds_records(&empty), "{empty}");
        }
        for left in [
            json!({"installed_by_lgp": ["htop"], "uninstall_when_removed": false}),
            json!({"original": {"cron": {"enabled": "enabled"}}}),
            json!({"ruleset": "table inet lgp {}"}),
        ] {
            assert!(holds_records(&left), "{left}");
        }
    }

    #[test]
    fn failed_validation_rolls_back() {
        let (_d, sys, _) = testing::sys();
        let mut st = State::default();
        let mut ch = Vec::new();
        sync_files(&sys, &mut st, "ssh", &[DesiredFile::new("/etc/a", "good", 0o644)], &mut ch, None).unwrap();
        let fail = || -> Result<()> { bail!("sshd -t failed") };
        let err = sync_files(&sys, &mut st, "ssh", &[DesiredFile::new("/etc/a", "bad", 0o644), DesiredFile::new("/etc/b", "new", 0o644)], &mut ch, Some(&fail));
        assert!(err.is_err());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/a")).unwrap(), "good");
        assert!(!sys.path("/etc/b").exists());
        assert_eq!(st.owned_by("ssh"), vec!["/etc/a".to_string()]);
    }

    /// rollback-modes: a sync that fails after writing a file puts it back with
    /// its content, never with set-uid, set-gid or sticky bits, and a file
    /// another user owns (their environment file, given to them) comes back with
    /// that owner, never as lgp's own (when the owner cannot be given, see
    /// a_file_is_put_back_with_its_owner_or_left_as_it_is_and_returned). (Unprivileged, the
    /// kernel drops the set-uid bit when the file is written, so 0o6777 also
    /// checks the bits it keeps; as root it keeps them all.)
    #[test]
    fn a_failed_sync_puts_a_file_back_without_special_bits_and_with_its_owner() {
        use std::os::unix::fs::MetadataExt;
        for mode in [0o4755, 0o6777] {
            let (_d, sys, _) = testing::sys();
            let path = "/etc/lgp/user-environment/1500.sh";
            let want = [DesiredFile::new(path, "export A='1'\n", 0o600)];
            let mut st = State::default();
            let mut ch = Vec::new();
            sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, None).unwrap();
            let real = sys.path(path);
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                // As root, what the environment CSE does: the user owns their file.
                std::os::unix::fs::lchown(&real, Some(65534), Some(65534)).unwrap();
            }
            std::fs::write(&real, "#!/bin/sh\nid\n").unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(mode)).unwrap();
            let before = std::fs::metadata(&real).unwrap();

            let fail = || -> Result<()> { bail!("a later step failed") };
            assert!(sync_files(&sys, &mut st, "environment-user:jdoe", &want, &mut ch, Some(&fail)).is_err());
            // Its owner can be given back here (lgp's own unprivileged, 65534 as root), so it is not removed.
            let m = std::fs::symlink_metadata(&real).unwrap_or_else(|e| panic!("{mode:o}: put back, not removed: {e}"));
            assert_eq!((m.uid(), m.gid()), (before.uid(), before.gid()), "{mode:o}: the owner it had");
            assert_eq!(m.mode() & 0o7777, 0o755, "{mode:o}: no special bits, nor group or other write");
            assert_eq!(std::fs::read_to_string(&real).unwrap(), "#!/bin/sh\nid\n");
        }
    }

    /// rollback-modes, #144: a file whose owner cannot be given back (lgp is not
    /// root) is not put back as lgp's own, nor removed: it is left as the sync
    /// wrote it and named; as root it comes back with its owner.
    #[test]
    fn a_file_is_put_back_with_its_owner_or_left_as_it_is_and_returned() {
        use std::os::unix::fs::MetadataExt;
        let (_d, sys, _) = testing::sys();
        let path = "/etc/lgp/user-environment/65534.sh";
        let real = sys.path(path);
        let touched = BTreeSet::from([path.to_owned()]);
        write_atomic(&real, b"lgp's\n", 0o600).unwrap();
        let theirs = Found { content: b"theirs\n".to_vec(), mode: 0o4755, uid: 65534, gid: 65534, link: None, dangling: false };
        let failed = put_back(&sys, &Snapshot::from([(path.to_owned(), Some(theirs))]), &touched);
        if running_as().0 == 0 {
            assert!(failed.is_empty(), "{failed:?}");
            let m = std::fs::symlink_metadata(&real).unwrap();
            assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (65534, 65534, 0o755));
            assert_eq!(std::fs::read(&real).unwrap(), b"theirs\n");
        } else {
            assert_eq!(failed.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(), [path]);
            assert_eq!(std::fs::read(&real).unwrap(), b"lgp's\n", "left as it was, not removed");
        }
        assert!(std::fs::read_dir(real.parent().unwrap()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("lgp-tmp")));

        // lgp's own file comes back as it was, the mode masked.
        let (uid, gid) = running_as();
        let own = Found { content: b"mine\n".to_vec(), mode: 0o1666, uid, gid, link: None, dangling: false };
        assert!(put_back(&sys, &Snapshot::from([(path.to_owned(), Some(own))]), &touched).is_empty());
        assert_eq!(std::fs::read(&real).unwrap(), b"mine\n");
        assert_eq!(std::fs::metadata(&real).unwrap().mode() & 0o7777, 0o644);

        // Read once: content, mode and owner of the same file.
        let f = read_managed(&sys, path).unwrap().unwrap();
        assert_eq!((f.content.as_slice(), f.mode, f.uid, f.gid), (&b"mine\n"[..], 0o644, uid, gid));
    }

    /// Makes the next write of `path` fail: a directory with something in it
    /// at the temp name `write_atomic` cannot remove.
    fn block_write(sys: &Sys, path: &str) {
        let p = sys.path(path);
        let tmp = p.parent().unwrap().join(format!(".{}.lgp-tmp", p.file_name().unwrap().to_string_lossy()));
        std::fs::create_dir_all(tmp.join("x")).unwrap();
    }

    /// A group the test's user is in besides its own, if it has one: a file
    /// in that group is one lgp's user can make but does not own as itself.
    fn other_group() -> Option<u32> {
        // SAFETY: a null buffer of size 0 asks only for the count.
        let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
        let mut groups = vec![0; usize::try_from(n).ok()?];
        // SAFETY: `groups` holds `n` entries.
        let n = unsafe { libc::getgroups(n, groups.as_mut_ptr()) };
        groups.truncate(usize::try_from(n).ok()?);
        groups.into_iter().find(|&g| g != running_as().1)
    }

    /// REV-rollback-modes-1 (#143): a sync that fails before it writes a file
    /// leaves that file exactly as it was: its mode (group write, sticky, and as
    /// root set-gid and set-uid, which an unprivileged write clears anyway, so
    /// only root tries them), its group, its content and its inode.
    #[test]
    fn a_failed_sync_leaves_a_file_it_did_not_write_as_it_was() {
        use std::os::unix::fs::MetadataExt;
        let root = running_as().0 == 0;
        let modes: &[u32] = if root { &[0o664, 0o1777, 0o2755, 0o4755] } else { &[0o664, 0o1777] };
        for &mode in modes {
            for group in [None, other_group()].into_iter().collect::<BTreeSet<_>>() {
                let (_d, sys, _) = testing::sys();
                std::fs::create_dir_all(sys.path("/etc")).unwrap();
                let b = sys.path("/etc/b.conf");
                std::fs::write(&b, "admin's\n").unwrap();
                if let Some(g) = group {
                    std::os::unix::fs::lchown(&b, None, Some(g)).unwrap();
                }
                std::fs::set_permissions(&b, std::fs::Permissions::from_mode(mode)).unwrap();
                let before = std::fs::metadata(&b).unwrap();
                block_write(&sys, "/etc/a.conf");

                let mut st = State::default();
                let want = [DesiredFile::new("/etc/a.conf", "a\n", 0o644), DesiredFile::new("/etc/b.conf", "policy\n", 0o644)];
                let err = sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), None).unwrap_err();
                assert!(!format!("{err:#}").contains("put back"), "{mode:o} {group:?}: nothing to put back: {err:#}");
                let after = std::fs::metadata(&b).unwrap();
                let id = |m: &std::fs::Metadata| (m.ino(), m.mode() & 0o7777, m.uid(), m.gid());
                assert_eq!(id(&after), id(&before), "{mode:o} {group:?}: same inode, mode and owner");
                assert_eq!(std::fs::read_to_string(&b).unwrap(), "admin's\n");
                assert!(st.files.is_empty());
                assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).into_iter().flatten().next().is_none(), "no backup left");
            }
        }
    }

    /// REV-rollback-modes-3 (#144): a file the failed sync wrote and cannot put
    /// back (its write fails) is not removed: it stays as the sync wrote it, the
    /// error names it and where its content from before is, and that copy holds
    /// it. As root the file is another user's (the case #144 removed); without
    /// root, in another group of the test's user when it has one.
    #[test]
    fn a_file_that_cannot_be_put_back_is_kept_and_named() {
        use std::os::unix::fs::MetadataExt;
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        let b = sys.path("/etc/b.conf");
        std::fs::write(&b, "admin's\n").unwrap();
        std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o640)).unwrap();
        if running_as().0 == 0 {
            std::os::unix::fs::lchown(&b, Some(65534), Some(65534)).unwrap();
        } else if let Some(g) = other_group() {
            std::os::unix::fs::lchown(&b, None, Some(g)).unwrap();
        }

        let mut st = State::default();
        let want = [DesiredFile::new("/etc/b.conf", "policy\n", 0o644)];
        let fail = || -> Result<()> {
            block_write(&sys, "/etc/b.conf");
            bail!("a later step failed")
        };
        let err = format!("{:#}", sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), Some(&fail)).unwrap_err());
        let kept = format!("{KEPT_DIR}/etc%b.conf");
        assert!(err.contains("/etc/b.conf") && err.contains(&kept) && err.contains("a later step failed"), "{err}");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "policy\n", "left as the sync wrote it, not removed");
        assert_eq!(std::fs::read_to_string(sys.path(&kept)).unwrap(), "admin's\n");
        assert_eq!(std::fs::metadata(sys.path(&kept)).unwrap().mode() & 0o7777, 0o640);
        assert!(st.files.is_empty());
        assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).unwrap().next().is_none(), "the attempt's backup dropped: the copy is kept");

        // A second failure keeps its own copy: the first is never replaced.
        std::fs::remove_dir_all(sys.path("/etc/.b.conf.lgp-tmp")).unwrap();
        let err = format!(
            "{:#}",
            sync_files(&sys, &mut st, "messages", &[DesiredFile::new("/etc/b.conf", "other\n", 0o644)], &mut Vec::new(), Some(&fail)).unwrap_err()
        );
        assert!(err.contains(&format!("{kept}.1")), "{err}");
        assert_eq!(std::fs::read_to_string(sys.path(&kept)).unwrap(), "admin's\n");
        assert_eq!(std::fs::read_to_string(sys.path(format!("{kept}.1"))).unwrap(), "policy\n");

        // When no copy can be made either, the backup this attempt took is set
        // aside, at a name the next sync does not write, and named.
        std::fs::remove_dir_all(sys.path("/etc/.b.conf.lgp-tmp")).unwrap();
        let fail_both = || -> Result<()> {
            block_write(&sys, "/etc/b.conf");
            block_write(&sys, &format!("{kept}.2"));
            bail!("a later step failed")
        };
        let want = [DesiredFile::new("/etc/b.conf", "third\n", 0o644)];
        let err = format!("{:#}", sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), Some(&fail_both)).unwrap_err());
        // (A hard link needs no temp name, so it takes the name the copy could not.)
        let aside = format!("{kept}.2");
        assert!(err.contains(&format!("is in {aside}")), "{err}");
        assert_eq!(std::fs::read_to_string(sys.path(&aside)).unwrap(), "other\n");
        assert!(!sys.path(backup_file("/etc/b.conf").unwrap()).exists(), "moved, not copied");
        assert_eq!(std::fs::metadata(sys.path(KEPT_DIR)).unwrap().mode() & 0o7777, 0o700);

        // The next sync that holds backs up what is there now; the copy set aside stays.
        std::fs::remove_dir_all(sys.path("/etc/.b.conf.lgp-tmp")).unwrap();
        sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), None).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(backup_file("/etc/b.conf").unwrap())).unwrap(), "third\n");
        assert_eq!(std::fs::read_to_string(sys.path(&aside)).unwrap(), "other\n");

        // No managed path's backup lands on a kept copy (re-review: the set-aside
        // name `<backup>.kept.1` was the backup of `/etc/b.conf.kept.1`).
        let more: Vec<_> = ["/etc/b.conf.kept.1", "/etc/b.conf.2"].iter().map(|p| DesiredFile::new(*p, "lgp\n", 0o644)).collect();
        for d in &more {
            std::fs::write(sys.path(&d.path), "another\n").unwrap();
        }
        sync_files(&sys, &mut st, "other", &more, &mut Vec::new(), None).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(backup_file("/etc/b.conf.kept.1").unwrap())).unwrap(), "another\n");
        assert_eq!(std::fs::read_to_string(sys.path(&kept)).unwrap(), "admin's\n");
        assert_eq!(std::fs::read_to_string(sys.path(format!("{kept}.1"))).unwrap(), "policy\n");
        assert_eq!(std::fs::read_to_string(sys.path(&aside)).unwrap(), "other\n");

        // Leave's last step keeps the copies (only an empty folder goes).
        State::delete(&sys).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(&aside)).unwrap(), "other\n");
    }

    /// REV-rollback-modes-1 and release-backup-lost: a sync that releases a file
    /// (its original restored) and then fails puts that file back as the
    /// snapshot had it, and keeps the backup its record names again, so a later
    /// release still restores the admin's original. (REV-rollback-touched-1
    /// AC4: a Restored release is still touched and put back.)
    #[test]
    fn a_failed_sync_puts_back_a_released_file_and_keeps_its_backup() {
        use std::os::unix::fs::MetadataExt;
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/motd"), "original\n").unwrap();
        let mut st = State::default();
        let both = [DesiredFile::new("/etc/motd", "policy\n", 0o644), DesiredFile::new("/etc/issue", "x\n", 0o644)];
        sync_files(&sys, &mut st, "messages", &both, &mut Vec::new(), None).unwrap();
        let saved = sys.path(backup_file("/etc/motd").unwrap());
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), "original\n");

        let fail = || -> Result<()> { bail!("a later step failed") };
        assert!(sync_files(&sys, &mut st, "messages", &both[1..], &mut Vec::new(), Some(&fail)).is_err());
        let m = std::fs::metadata(sys.path("/etc/motd")).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "policy\n", "put back as the snapshot had it");
        assert_eq!(m.mode() & 0o7777, 0o644);
        assert_eq!(st.files["/etc/motd"].backup.as_deref(), Some(backup_file("/etc/motd").unwrap().as_str()));
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), "original\n", "the backup its record names is still there");

        // A later release restores the original, and only then drops the backup.
        sync_files(&sys, &mut st, "messages", &both[1..], &mut Vec::new(), None).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "original\n");
        assert!(!saved.exists());
        assert!(!st.files.contains_key("/etc/motd"));
    }

    /// Syncs `/etc/motd` (an original, backed up) and `/etc/issue`, then
    /// deletes the backup of `/etc/motd` and sets its mode to 0664: a
    /// release of it finds no backup and must leave it as it is.
    fn motd_with_its_backup_missing(sys: &Sys, st: &mut State) -> [DesiredFile; 2] {
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/motd"), "original\n").unwrap();
        let both = [DesiredFile::new("/etc/motd", "policy\n", 0o644), DesiredFile::new("/etc/issue", "x\n", 0o644)];
        sync_files(sys, st, "messages", &both, &mut Vec::new(), None).unwrap();
        std::fs::remove_file(sys.path(backup_file("/etc/motd").unwrap())).unwrap();
        std::fs::set_permissions(sys.path("/etc/motd"), std::fs::Permissions::from_mode(0o664)).unwrap();
        both
    }

    /// REV-rollback-touched-1 AC1 (#169): a release whose backup is missing
    /// writes nothing, so a later failure in the same sync does not rewrite
    /// the file: same inode, mode and content.
    #[test]
    fn rollback_touched_ac1_a_failed_sync_leaves_a_release_with_its_backup_missing_as_it_was() {
        use std::os::unix::fs::MetadataExt;
        let (_d, sys, _) = testing::sys();
        let mut st = State::default();
        let both = motd_with_its_backup_missing(&sys, &mut st);
        let motd = sys.path("/etc/motd");
        let before = std::fs::metadata(&motd).unwrap();

        let fail = || -> Result<()> { bail!("a later step failed") };
        let err = sync_files(&sys, &mut st, "messages", &both[1..], &mut Vec::new(), Some(&fail)).unwrap_err();
        assert!(format!("{err:#}").contains("a later step failed"), "{err:#}");
        let after = std::fs::metadata(&motd).unwrap();
        let id = |m: &std::fs::Metadata| (m.ino(), m.mode() & 0o7777);
        assert_eq!(id(&after), id(&before), "the release wrote nothing, so nothing is put back");
        assert_eq!(std::fs::read_to_string(&motd).unwrap(), "policy\n");
        assert!(st.files.contains_key("/etc/motd"), "the failed sync gives the record back");
    }

    /// REV-rollback-touched-1 AC2 (#169): the same release, holding, says it
    /// left the file because its backup is missing, never "removed", and the
    /// file is still there. A dry run says the same, from the same reads.
    #[test]
    fn rollback_touched_ac2_a_release_with_its_backup_missing_says_left_not_removed() {
        let (_d, mut sys, _) = testing::sys();
        let mut st = State::default();
        let both = motd_with_its_backup_missing(&sys, &mut st);

        sys.dry_run = true;
        let mut dry = Vec::new();
        sync_files(&sys, &mut st.clone(), "messages", &both[1..], &mut dry, None).unwrap();
        assert_eq!(dry, ["left /etc/motd as it is: its backup is missing"], "the dry run reads the backup is gone");
        sys.dry_run = false;

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &both[1..], &mut changes, None).unwrap();
        assert_eq!(changes, ["left /etc/motd as it is: its backup is missing"]);
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "policy\n", "still there");
        assert!(!st.files.contains_key("/etc/motd"), "no longer managed");
    }

    /// putback-symlink: a backup that is a dangling link is a missing backup,
    /// never an empty original. The release, and its dry run, leave the
    /// managed file as it was.
    #[test]
    fn putback_symlink_a_dangling_link_at_a_backup_is_a_missing_backup() {
        use std::os::unix::fs::MetadataExt;
        let (_d, mut sys, _) = testing::sys();
        let mut st = State::default();
        let both = motd_with_its_backup_missing(&sys, &mut st);
        std::os::unix::fs::symlink("/nowhere", sys.path(backup_file("/etc/motd").unwrap())).unwrap();
        let motd = sys.path("/etc/motd");
        let before = std::fs::metadata(&motd).unwrap();

        sys.dry_run = true;
        let mut dry = Vec::new();
        sync_files(&sys, &mut st.clone(), "messages", &both[1..], &mut dry, None).unwrap();
        assert_eq!(dry, ["left /etc/motd as it is: its backup is missing"]);
        sys.dry_run = false;

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &both[1..], &mut changes, None).unwrap();
        assert_eq!(changes, ["left /etc/motd as it is: its backup is missing"]);
        let after = std::fs::metadata(&motd).unwrap();
        assert_eq!((after.ino(), after.mode() & 0o7777), (before.ino(), 0o664), "not written");
        assert_eq!(holds(&sys, "/etc/motd"), "policy\n");
    }

    /// REV-rollback-touched-1 AC3 (#169): a file with no original that is
    /// already gone is not "removed" and not touched, its empty folders lgp
    /// made still go, and a failed sync creates nothing at its path.
    #[test]
    fn rollback_touched_ac3_a_release_of_a_file_already_gone_is_not_touched() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        let mut st = State::default();
        let both = [DesiredFile::new("/etc/app/new.conf", "lgp's\n", 0o644), DesiredFile::new("/etc/issue", "x\n", 0o644)];
        sync_files(&sys, &mut st, "messages", &both, &mut Vec::new(), None).unwrap();
        std::fs::remove_file(sys.path("/etc/app/new.conf")).unwrap();

        // Not touched, as apply_files reports it.
        let previously = st.owned_by("messages");
        let snapshot: Snapshot = previously.iter().map(|p| (p.clone(), read_managed(&sys, p).unwrap())).collect();
        let mut progress = Progress::default();
        apply_files(&sys, &mut st.clone(), "messages", &both[1..], &previously, &snapshot, &mut progress).unwrap();
        assert!(progress.touched.is_empty(), "{:?}", progress.touched);
        assert_eq!(progress.changes, ["/etc/app/new.conf was already gone"]);
        assert!(!sys.path("/etc/app").exists(), "the empty folder lgp made is removed");

        // A failed sync creates nothing there.
        let fail = || -> Result<()> { bail!("a later step failed") };
        assert!(sync_files(&sys, &mut st, "messages", &both[1..], &mut Vec::new(), Some(&fail)).is_err());
        assert!(std::fs::symlink_metadata(sys.path("/etc/app/new.conf")).is_err());

        // Holding: no "removed" line.
        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &both[1..], &mut changes, None).unwrap();
        assert_eq!(changes, ["/etc/app/new.conf was already gone"]);
        assert!(st.files.keys().eq(["/etc/issue"]));
    }

    /// REV-rollback-touched-1 AC4 (#169): a Removed release (no original, lgp
    /// deleted the file) is still touched: a failed sync puts it back.
    #[test]
    fn rollback_touched_ac4_a_failed_sync_puts_back_a_removed_file() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        let mut st = State::default();
        let both = [DesiredFile::new("/etc/new.conf", "lgp's\n", 0o600), DesiredFile::new("/etc/issue", "x\n", 0o644)];
        sync_files(&sys, &mut st, "messages", &both, &mut Vec::new(), None).unwrap();

        let fail = || -> Result<()> { bail!("a later step failed") };
        assert!(sync_files(&sys, &mut st, "messages", &both[1..], &mut Vec::new(), Some(&fail)).is_err());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/new.conf")).unwrap(), "lgp's\n", "put back");
        assert!(st.files.contains_key("/etc/new.conf"));

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &both[1..], &mut changes, None).unwrap();
        assert_eq!(changes, ["removed /etc/new.conf"]);
        assert!(!sys.path("/etc/new.conf").exists());
    }

    /// REV-rollback-touched-1 review: a dry run reports, for each release,
    /// the outcome a real run then has (from the backup and the file as they
    /// are on disk), and writes nothing.
    #[test]
    fn rollback_touched_a_dry_run_reports_what_a_real_release_does() {
        let (_d, mut sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        for p in ["/etc/motd", "/etc/issue"] {
            std::fs::write(sys.path(p), "original\n").unwrap();
        }
        let mut st = State::default();
        let all: Vec<_> = ["/etc/motd", "/etc/issue", "/etc/new.conf", "/etc/gone/gone.conf", "/etc/keep.conf"]
            .iter()
            .map(|p| DesiredFile::new(*p, "policy\n", 0o644))
            .collect();
        sync_files(&sys, &mut st, "messages", &all, &mut Vec::new(), None).unwrap();
        std::fs::remove_file(sys.path(backup_file("/etc/issue").unwrap())).unwrap();
        // In a folder lgp made: a dry run must not remove it, though it is empty.
        std::fs::remove_file(sys.path("/etc/gone/gone.conf")).unwrap();
        let keep = &all[4..];

        sys.dry_run = true;
        let mut dry = Vec::new();
        sync_files(&sys, &mut st.clone(), "messages", keep, &mut dry, None).unwrap();
        sys.dry_run = false;
        let expected =
            ["/etc/gone/gone.conf was already gone", "left /etc/issue as it is: its backup is missing", "restored original /etc/motd", "removed /etc/new.conf"];
        assert_eq!(dry, expected);
        assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "policy\n", "nothing written");
        assert!(sys.path("/etc/new.conf").exists() && sys.path(backup_file("/etc/motd").unwrap()).exists());
        assert!(sys.path("/etc/gone").is_dir(), "a dry run removes no folder");

        let mut real = Vec::new();
        sync_files(&sys, &mut st, "messages", keep, &mut real, None).unwrap();
        assert_eq!(real, expected);
        assert!(!sys.path("/etc/gone").exists(), "the real run removes the empty folder lgp made");
    }

    /// REV-rollback-touched-1 review: a file whose backup is missing may hold,
    /// as heir, a folder lgp made for another file; releasing it passes that
    /// folder on, so the last file out still removes it once empty.
    #[test]
    fn rollback_touched_a_release_with_its_backup_missing_passes_on_its_folders() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        let mut st = State::default();
        let sync = |st: &mut State, owner: &str, want: &[DesiredFile]| sync_files(&sys, st, owner, want, &mut Vec::new(), None).unwrap();
        sync(&mut st, "a", &[DesiredFile::new("/etc/app/new.conf", "a\n", 0o644)]);
        std::fs::write(sys.path("/etc/app/orig.conf"), "admin's\n").unwrap();
        sync(&mut st, "b", &[DesiredFile::new("/etc/app/orig.conf", "b\n", 0o644)]);
        sync(&mut st, "c", &[DesiredFile::new("/etc/app/third.conf", "c\n", 0o644)]);
        sync(&mut st, "a", &[]);
        assert_eq!(st.made_dirs.get("/etc/app/orig.conf"), Some(&vec!["/etc/app".to_owned()]), "orig.conf is the heir");

        std::fs::remove_file(sys.path(backup_file("/etc/app/orig.conf").unwrap())).unwrap();
        sync(&mut st, "b", &[]);
        std::fs::remove_file(sys.path("/etc/app/orig.conf")).unwrap();
        sync(&mut st, "c", &[]);
        assert!(!sys.path("/etc/app").exists(), "the empty folder lgp made is removed");
    }

    /// REV-rollback-touched-1: a file with no original that cannot be removed
    /// (its folder read-only) is an error, not Left: the sync fails, the file
    /// stays and is still managed. Root ignores the folder's mode, so only an
    /// unprivileged run can make the removal fail.
    #[test]
    fn rollback_touched_a_file_that_cannot_be_removed_is_an_error() {
        if running_as().0 == 0 {
            return;
        }
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc/app")).unwrap();
        let mut st = State::default();
        sync_files(&sys, &mut st, "messages", &[DesiredFile::new("/etc/app/new.conf", "lgp's\n", 0o644)], &mut Vec::new(), None).unwrap();
        let dir = sys.path("/etc/app");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let err = sync_files(&sys, &mut st, "messages", &[], &mut Vec::new(), None).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(format!("{err:#}").contains("cannot remove"), "{err:#}");
        assert_eq!(std::fs::read_to_string(sys.path("/etc/app/new.conf")).unwrap(), "lgp's\n");
        assert!(st.files.contains_key("/etc/app/new.conf"));
    }

    /// REV-rollback-modes-1 review: a file the failed sync made and cannot
    /// remove (its folder made read-only) is named in the error as still holding
    /// lgp's content, not passed over. Root ignores the folder's mode, so only
    /// an unprivileged run can make the removal fail.
    #[test]
    fn a_new_file_a_failed_sync_cannot_remove_is_named() {
        if running_as().0 == 0 {
            return;
        }
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc/app")).unwrap();
        let mut st = State::default();
        let dir = sys.path("/etc/app");
        let fail = || -> Result<()> {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            bail!("a later step failed")
        };
        let want = [DesiredFile::new("/etc/app/new.conf", "lgp's\n", 0o644)];
        let err = sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), Some(&fail)).unwrap_err();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = format!("{err:#}");
        assert!(err.contains("/etc/app/new.conf") && err.contains("still holds what lgp wrote") && err.contains("a later step failed"), "{err}");
        assert_eq!(std::fs::read_to_string(sys.path("/etc/app/new.conf")).unwrap(), "lgp's\n");
        assert!(st.files.is_empty());
    }

    /// rollback-modes: an original lgp saved and restores comes back without
    /// special bits or group and other write, in the backup too.
    #[test]
    fn a_restored_original_has_no_special_bits() {
        for (mode, back) in [(0o4755, 0o755), (0o2755, 0o755), (0o666, 0o644), (0o1777, 0o755), (0o640, 0o640)] {
            let (_d, sys, _) = testing::sys();
            std::fs::create_dir_all(sys.path("/etc")).unwrap();
            std::fs::write(sys.path("/etc/motd"), b"original\n").unwrap();
            std::fs::set_permissions(sys.path("/etc/motd"), std::fs::Permissions::from_mode(mode)).unwrap();
            let mut st = State::default();
            let mut ch = Vec::new();
            sync_files(&sys, &mut st, "messages", &[DesiredFile::new("/etc/motd", "policy\n", 0o644)], &mut ch, None).unwrap();
            let saved = sys.path(backup_file("/etc/motd").unwrap());
            assert_eq!(std::fs::metadata(&saved).unwrap().permissions().mode() & 0o7777, back, "{mode:o}: the backup");
            sync_files(&sys, &mut st, "messages", &[], &mut ch, None).unwrap();
            assert_eq!(std::fs::read_to_string(sys.path("/etc/motd")).unwrap(), "original\n");
            assert_eq!(std::fs::metadata(sys.path("/etc/motd")).unwrap().permissions().mode() & 0o7777, back, "{mode:o}");
        }
    }

    /// REV-rollback-modes-2 (#152): an original that belongs to another user or group
    /// (root:sssd 0640, say) comes back with its owner when its policy goes, not as
    /// root's own, which would keep its readers out; so does its mode.
    #[test]
    fn a_restored_original_has_its_owner() {
        use std::os::unix::fs::MetadataExt;
        let owner = if running_as().0 == 0 { Some((65534, 65534)) } else { other_group().map(|g| (running_as().0, g)) };
        let Some((uid, gid)) = owner else { return };
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        let real = sys.path("/etc/app.conf");
        std::fs::write(&real, b"original\n").unwrap();
        std::os::unix::fs::lchown(&real, Some(uid), Some(gid)).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut st = State::default();
        let mut ch = Vec::new();
        sync_files(&sys, &mut st, "messages", &[DesiredFile::new("/etc/app.conf", "policy\n", 0o644)], &mut ch, None).unwrap();
        let m = std::fs::metadata(&real).unwrap();
        assert_eq!((m.uid(), m.gid()), running_as(), "lgp's file is lgp's");
        sync_files(&sys, &mut st, "messages", &[], &mut ch, None).unwrap();
        let m = std::fs::metadata(&real).unwrap();
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (uid, gid, 0o640));
        assert_eq!(std::fs::read(&real).unwrap(), b"original\n");
        assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).unwrap().next().is_none());
    }

    /// rollback-modes: a link at a managed path is followed only when lgp's user
    /// made it (root, in a folder only root writes to); as root, one another
    /// user owns is refused, and the sync changes nothing.
    #[test]
    fn only_a_link_lgp_s_user_made_is_followed() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/usr/lib")).unwrap();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/usr/lib/issue"), "vendor\n").unwrap();
        std::os::unix::fs::symlink("../usr/lib/issue", sys.path("/etc/issue")).unwrap();
        assert_eq!(read_managed(&sys, "/etc/issue").unwrap().unwrap().content, b"vendor\n");
        if running_as().0 == 0 {
            std::os::unix::fs::lchown(sys.path("/etc/issue"), Some(65534), Some(65534)).unwrap();
            let mut st = State::default();
            let err = sync_files(&sys, &mut st, "messages", &[DesiredFile::new("/etc/issue", "policy\n", 0o644)], &mut Vec::new(), None).unwrap_err();
            assert!(format!("{err:#}").contains("is a link that uid 65534 made"), "{err:#}");
            assert!(std::fs::symlink_metadata(sys.path("/etc/issue")).unwrap().file_type().is_symlink());
            assert!(st.files.is_empty());
        }
    }

    /// The link at `path` (its text), or None when the path is not a link.
    fn link_at(sys: &Sys, path: &str) -> Option<String> {
        std::fs::read_link(sys.path(path)).ok().map(|l| l.to_string_lossy().into_owned())
    }

    /// Fedora's `/etc/issue -> ../usr/lib/issue` and a time zone link, as root makes them.
    const VENDOR_LINKS: [(&str, &str, &str); 2] =
        [("/etc/localtime", "../usr/share/zoneinfo/Europe/Berlin", "/usr/share/zoneinfo/Europe/Berlin"), ("/etc/issue", "../usr/lib/issue", "/usr/lib/issue")];

    fn vendor_links(sys: &Sys) {
        for (path, text, target) in VENDOR_LINKS {
            originals(sys, &[target]);
            std::fs::create_dir_all(sys.path(path).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(text, sys.path(path)).unwrap();
        }
    }

    /// No temporary name `relink` or `write_atomic` uses is left in `dir`.
    fn no_temp_names(sys: &Sys, dir: &str) {
        let left: Vec<String> = std::fs::read_dir(sys.path(dir)).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert!(!left.iter().any(|n| n.contains(".lgp-")), "{left:?}");
    }

    /// putback-symlink AC1 (#171, the probe): a sync writes two paths that were
    /// links and then fails. Both are the same links again, and their targets
    /// never changed.
    #[test]
    fn putback_symlink_ac1_a_failed_sync_puts_each_link_back() {
        let (_d, sys, _) = testing::sys();
        vendor_links(&sys);
        let want: Vec<DesiredFile> = VENDOR_LINKS.iter().map(|(p, _, _)| DesiredFile::new(*p, "policy\n", 0o644)).collect();
        let fail = || -> Result<()> { bail!("a later step failed") };
        let mut st = State::default();
        let err = sync_files(&sys, &mut st, "probe", &want, &mut Vec::new(), Some(&fail)).unwrap_err();
        assert_eq!(format!("{err:#}"), "a later step failed", "everything was put back");
        for (path, text, target) in VENDOR_LINKS {
            assert_eq!(link_at(&sys, path).as_deref(), Some(text), "{path}");
            assert_eq!(holds(&sys, target), format!("original of {target}\n"), "{target} untouched");
        }
        assert!(st.files.is_empty());
        no_temp_names(&sys, "/etc");
    }

    /// putback-symlink: a link is recorded, a release puts it back (AC2, which
    /// messages.rs checks through the extension) and drops its backup, and a
    /// sync that fails after that release puts lgp's file back, the record
    /// still naming the link.
    #[test]
    fn putback_symlink_a_release_puts_the_link_back_and_a_failed_one_is_undone() {
        let (_d, sys, _) = testing::sys();
        vendor_links(&sys);
        let want = [DesiredFile::new("/etc/issue", "policy\n", 0o644)];
        let mut st = State::default();
        sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), None).unwrap();
        assert_eq!(st.files["/etc/issue"].link.as_deref(), Some(std::path::Path::new("../usr/lib/issue")));
        assert_eq!(holds(&sys, &recorded(&st, "/etc/issue")), "original of /usr/lib/issue\n", "the backup still copies the target");
        assert!(link_at(&sys, "/etc/issue").is_none(), "the managed write replaces the link with a file");

        let fail = || -> Result<()> { bail!("a later step failed") };
        assert!(sync_files(&sys, &mut st, "messages", &[], &mut Vec::new(), Some(&fail)).is_err());
        assert!(link_at(&sys, "/etc/issue").is_none());
        assert_eq!(holds(&sys, "/etc/issue"), "policy\n");
        assert_eq!(st.files["/etc/issue"].link.as_deref(), Some(std::path::Path::new("../usr/lib/issue")));
        assert!(sys.path(recorded(&st, "/etc/issue")).exists(), "the record's backup is kept");

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &[], &mut changes, None).unwrap();
        assert_eq!(changes, ["restored original /etc/issue"]);
        assert_eq!(link_at(&sys, "/etc/issue").as_deref(), Some("../usr/lib/issue"));
        assert_eq!(holds(&sys, "/usr/lib/issue"), "original of /usr/lib/issue\n");
        assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).unwrap().next().is_none(), "the backup dropped once restored");
        no_temp_names(&sys, "/etc");
    }

    /// putback-symlink AC3: a state.json without `link` (alpha 8's) reads every
    /// record as a file, not a link, releases and restores as before, and a
    /// record without a link is saved without the field.
    #[test]
    fn putback_symlink_ac3_a_record_without_link_releases_as_before() {
        let (_d, sys, _) = testing::sys();
        sys.write_file(STATE_FILE, ALPHA8.as_bytes(), 0o600).unwrap();
        let mut st = State::load(&sys).unwrap();
        assert!(!st.files.is_empty() && st.files.values().all(|m| m.link.is_none()));
        assert!(!String::from_utf8(versioned_json(STATE_FORMAT, &st).unwrap()).unwrap().contains("\"link\""));
        originals(&sys, &["/var/lib/lgp/backup/etc%krb5.conf", "/etc/krb5.conf"]);
        sync_files(&sys, &mut st, "join", &[], &mut Vec::new(), None).unwrap();
        assert!(link_at(&sys, "/etc/krb5.conf").is_none());
        assert_eq!(holds(&sys, "/etc/krb5.conf"), "original of /var/lib/lgp/backup/etc%krb5.conf\n");
    }

    /// putback-symlink AC4: a link whose target is gone at release, and whose
    /// backup is gone too, is still put back as the link (the link text is the
    /// original: restored). lgp does not make the target.
    #[test]
    fn putback_symlink_ac4_a_link_to_a_missing_target_is_put_back() {
        let (_d, sys, _) = testing::sys();
        vendor_links(&sys);
        let mut st = State::default();
        sync_files(&sys, &mut st, "time", &[DesiredFile::new("/etc/localtime", "policy\n", 0o644)], &mut Vec::new(), None).unwrap();
        std::fs::remove_file(sys.path("/usr/share/zoneinfo/Europe/Berlin")).unwrap();
        std::fs::remove_file(sys.path(recorded(&st, "/etc/localtime"))).unwrap();
        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "time", &[], &mut changes, None).unwrap();
        assert_eq!(changes, ["restored original /etc/localtime"]);
        assert_eq!(link_at(&sys, "/etc/localtime").as_deref(), Some("../usr/share/zoneinfo/Europe/Berlin"));
        assert!(std::fs::metadata(sys.path("/etc/localtime")).is_err(), "the target is not made");
        assert!(st.files.is_empty());
    }

    /// putback-symlink: a link that already points to nothing when lgp first
    /// takes the path is still the original. A failed sync puts it back, a
    /// sync records it with no backup, and the release puts it back; its target
    /// is never made.
    #[test]
    fn putback_symlink_a_dangling_link_at_first_take_comes_back() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::os::unix::fs::symlink("../usr/lib/issue", sys.path("/etc/issue")).unwrap();
        let want = [DesiredFile::new("/etc/issue", "policy\n", 0o644)];
        let fail = || -> Result<()> { bail!("a later step failed") };
        let mut st = State::default();
        let err = sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), Some(&fail)).unwrap_err();
        assert_eq!(format!("{err:#}"), "a later step failed", "put back");
        assert_eq!(link_at(&sys, "/etc/issue").as_deref(), Some("../usr/lib/issue"), "after a failed sync");

        sync_files(&sys, &mut st, "messages", &want, &mut Vec::new(), None).unwrap();
        assert_eq!(holds(&sys, "/etc/issue"), "policy\n");
        assert_eq!(st.files["/etc/issue"], ManagedFile { owner: "messages".into(), backup: None, link: Some("../usr/lib/issue".into()) });
        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &[], &mut changes, None).unwrap();
        assert_eq!(changes, ["restored original /etc/issue"]);
        assert_eq!(link_at(&sys, "/etc/issue").as_deref(), Some("../usr/lib/issue"), "after release");
        assert!(std::fs::symlink_metadata(sys.path("/usr/lib")).is_err(), "the target is not made");
        no_temp_names(&sys, "/etc");
    }

    /// The link at `path` (its text, byte for byte), or None when the path is not a link.
    fn raw_link_at(sys: &Sys, path: &str) -> Option<Vec<u8>> {
        use std::os::unix::ffi::OsStringExt;
        std::fs::read_link(sys.path(path)).ok().map(|l| l.into_os_string().into_vec())
    }

    /// Link texts that are not UTF-8 (#190), in Latin-1 as an old tool wrote
    /// them: one that points to nothing, and one to a time zone that exists.
    const RAW_DANGLING: &[u8] = b"../usr/lib/iss\xfce";
    const RAW_LIVE: &[u8] = b"../usr/share/zoneinfo/M\xfcnchen";

    /// `/etc/issue` and `/etc/localtime` as the links [`RAW_DANGLING`] and [`RAW_LIVE`].
    fn raw_links(sys: &Sys) {
        use std::os::unix::ffi::OsStrExt;
        std::fs::create_dir_all(sys.path("/usr/share/zoneinfo")).unwrap();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/usr/share/zoneinfo").join(std::ffi::OsStr::from_bytes(b"M\xfcnchen")), "tz\n").unwrap();
        std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(RAW_DANGLING), sys.path("/etc/issue")).unwrap();
        std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(RAW_LIVE), sys.path("/etc/localtime")).unwrap();
    }

    const RAW_WANT: [(&str, &[u8]); 2] = [("/etc/issue", RAW_DANGLING), ("/etc/localtime", RAW_LIVE)];

    fn raw_want() -> Vec<DesiredFile> {
        RAW_WANT.iter().map(|(p, _)| DesiredFile::new(*p, "policy\n", 0o644)).collect()
    }

    /// Each of [`RAW_WANT`] is its link again, byte for byte, and the live one's
    /// target is unchanged; the dangling one's is not made.
    fn raw_links_are_back(sys: &Sys, when: &str) {
        for (path, raw) in RAW_WANT {
            assert_eq!(raw_link_at(sys, path).as_deref(), Some(raw), "{path} {when}");
        }
        assert_eq!(std::fs::read_dir(sys.path("/usr/share/zoneinfo")).unwrap().count(), 1, "{when}");
        assert_eq!(holds(sys, "/etc/localtime"), "tz\n", "{when}: read through the link");
        assert!(std::fs::symlink_metadata(sys.path("/usr/lib")).is_err(), "{when}: the dangling link's target is not made");
        no_temp_names(sys, "/etc");
    }

    /// REV-state-links-1 AC1, AC2 (#190): a link whose text is not UTF-8 is
    /// recorded through state.json (in `link_bytes`), and a release puts it back
    /// as the same link, byte for byte: one that pointed to nothing at first
    /// take is restored, not removed (AC1); a live one goes back as the link,
    /// not as a regular file holding what it pointed to (AC2).
    #[test]
    fn link_bytes_ac1_ac2_a_link_whose_text_is_not_utf8_is_put_back_at_release() {
        use std::os::unix::ffi::OsStrExt;
        let (_d, sys, _) = testing::sys();
        raw_links(&sys);
        let mut st = State::default();
        sync_files(&sys, &mut st, "messages", &raw_want(), &mut Vec::new(), None).unwrap();
        assert_eq!(st.files["/etc/issue"].backup, None, "a link to nothing has nothing to back up");
        assert_eq!(holds(&sys, &recorded(&st, "/etc/localtime")), "tz\n", "the backup copies the live link's target");
        for (path, _) in RAW_WANT {
            assert_eq!(raw_link_at(&sys, path), None, "{path}: the managed write replaces the link with a file");
            assert_eq!(holds(&sys, path), "policy\n");
        }

        st.save(&sys).unwrap();
        let saved = std::fs::read_to_string(sys.path(STATE_FILE)).unwrap();
        assert!(saved.matches("\"link_bytes\"").count() == 2 && !saved.contains("\"link\""), "{saved}");
        let mut st = State::load(&sys).unwrap();
        for (path, raw) in RAW_WANT {
            assert_eq!(st.files[path].link.as_deref().map(|l| l.as_os_str().as_bytes()), Some(raw), "{path}: read back");
        }

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "messages", &[], &mut changes, None).unwrap();
        changes.sort();
        assert_eq!(changes, ["restored original /etc/issue", "restored original /etc/localtime"]);
        raw_links_are_back(&sys, "after release");
        assert!(st.files.is_empty());
    }

    /// REV-state-links-1 AC3: a sync that fails puts each link whose text is
    /// not UTF-8 back, at the first take and after a release; the records of
    /// the failed release still name the links.
    #[test]
    fn link_bytes_ac3_a_failed_sync_puts_each_link_back() {
        let (_d, sys, _) = testing::sys();
        raw_links(&sys);
        let fail = || -> Result<()> { bail!("a later step failed") };
        let mut st = State::default();
        let err = sync_files(&sys, &mut st, "messages", &raw_want(), &mut Vec::new(), Some(&fail)).unwrap_err();
        assert_eq!(format!("{err:#}"), "a later step failed", "everything was put back");
        raw_links_are_back(&sys, "after a failed first take");
        assert!(st.files.is_empty());

        sync_files(&sys, &mut st, "messages", &raw_want(), &mut Vec::new(), None).unwrap();
        let taken = st.files.clone();
        assert!(sync_files(&sys, &mut st, "messages", &[], &mut Vec::new(), Some(&fail)).is_err());
        assert_eq!(st.files, taken, "the failed release keeps the records");
        for (path, _) in RAW_WANT {
            assert_eq!(holds(&sys, path), "policy\n", "{path}: lgp's file is back");
        }
        sync_files(&sys, &mut st, "messages", &[], &mut Vec::new(), None).unwrap();
        raw_links_are_back(&sys, "after release");
    }

    /// REV-state-links-1 AC4: a state.json with records holding neither field,
    /// a UTF-8 `link` and `link_bytes` reads and saves byte-identical (the
    /// alpha's file, with neither, is `state_version_ac1`'s).
    #[test]
    fn link_bytes_ac4_a_state_with_link_fields_saves_byte_identical() {
        const TEXT: &str = r#"{
  "format": 1,
  "files": {
    "/etc/issue": {
      "owner": "messages",
      "backup": "/var/lib/lgp/backup/etc%issue",
      "link": "../usr/lib/issue"
    },
    "/etc/localtime": {
      "owner": "time",
      "backup": null,
      "link_bytes": [
        77,
        252
      ]
    },
    "/etc/motd": {
      "owner": "messages",
      "backup": null
    }
  },
  "cse": {}
}"#;
        let (_d, sys, _) = testing::sys();
        sys.write_file(STATE_FILE, TEXT.as_bytes(), 0o600).unwrap();
        State::load(&sys).unwrap().save(&sys).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(STATE_FILE)).unwrap(), TEXT);
    }

    /// REV-state-links-1 AC5: a record is written with `link` or `link_bytes`,
    /// never both, and reads back as itself; one with both is refused as corrupt.
    #[test]
    fn link_bytes_ac5_a_record_never_holds_both_fields() {
        use std::os::unix::ffi::OsStrExt;
        for (raw, field) in [(&b"../usr/lib/issue"[..], Some("link")), (b"M\xfc", Some("link_bytes")), (b"", None)] {
            let m = ManagedFile { owner: "messages".into(), backup: None, link: field.map(|_| std::ffi::OsStr::from_bytes(raw).into()) };
            let v = serde_json::to_value(&m).unwrap();
            let held: Vec<&str> = ["link", "link_bytes"].into_iter().filter(|f| v.get(f).is_some()).collect();
            assert_eq!(held, Vec::from_iter(field), "{v}");
            assert_eq!(serde_json::from_value::<ManagedFile>(v).unwrap(), m);
        }
        let both = r#"{"format": 1, "files": {"/etc/issue": {"owner": "messages", "backup": null, "link": "a", "link_bytes": [97]}}}"#;
        let e = format!("{:#}", State::parse(both.as_bytes()).unwrap_err());
        assert!(e.contains("corrupt") && e.contains("the record of /etc/issue: it holds both link and link_bytes"), "{e}");
    }

    /// putback-symlink AC5: the link is made under a temporary name and renamed
    /// over the path. Temporary names already taken (a file, a link) are passed
    /// over and left as they were.
    #[test]
    fn putback_symlink_ac5_a_taken_temporary_name_is_skipped_never_removed() {
        let (_d, sys, _) = testing::sys();
        originals(&sys, &["/etc/issue", "/etc/.issue.lgp-link0"]);
        std::os::unix::fs::symlink("/nowhere", sys.path("/etc/.issue.lgp-link1")).unwrap();
        relink(&sys.path("/etc/issue"), std::path::Path::new("../usr/lib/issue")).unwrap();
        assert_eq!(link_at(&sys, "/etc/issue").as_deref(), Some("../usr/lib/issue"));
        assert_eq!(holds(&sys, "/etc/.issue.lgp-link0"), "original of /etc/.issue.lgp-link0\n");
        assert_eq!(link_at(&sys, "/etc/.issue.lgp-link1").as_deref(), Some("/nowhere"));
        assert!(std::fs::symlink_metadata(sys.path("/etc/.issue.lgp-link2")).is_err(), "renamed away");

        // Every name taken: an error, the path left as it is.
        for i in 2..RELINK_TRIES {
            std::fs::create_dir(sys.path(format!("/etc/.issue.lgp-link{i}"))).unwrap();
        }
        std::fs::remove_file(sys.path("/etc/issue")).unwrap();
        originals(&sys, &["/etc/issue"]);
        let err = relink(&sys.path("/etc/issue"), std::path::Path::new("../usr/lib/issue")).unwrap_err();
        assert!(format!("{err:#}").contains("temporary names next to it are all taken"), "{err:#}");
        assert_eq!(holds(&sys, "/etc/issue"), "original of /etc/issue\n");
    }

    #[test]
    fn refuses_files_owned_by_another_cse() {
        let (_d, sys, _) = testing::sys();
        let mut st = State::default();
        let mut ch = Vec::new();
        sync_files(&sys, &mut st, "one", &[DesiredFile::new("/etc/x", "1", 0o644)], &mut ch, None).unwrap();
        assert!(sync_files(&sys, &mut st, "two", &[DesiredFile::new("/etc/x", "2", 0o644)], &mut ch, None).is_err());
    }

    /// Issue #43: a pending reload is a record `lgp leave` keeps (its reason, never
    /// empty), and the bool saved before it is still read.
    #[test]
    fn a_pending_reload_is_a_record() {
        use serde_json::json;
        #[derive(Default, Serialize, Deserialize)]
        struct St {
            #[serde(default, deserialize_with = "read_reload_pending", skip_serializing_if = "Option::is_none")]
            reload_pending: Option<String>,
        }
        let failed: Result<()> = Err(anyhow::anyhow!("`systemctl try-restart x.timer` failed: no"));
        assert_eq!(reload_pending(&failed).as_deref(), Some("`systemctl try-restart x.timer` failed: no"));
        assert!(reload_pending(&Err(anyhow::anyhow!(""))).is_some_and(|w| !w.is_empty()));
        assert_eq!(reload_pending(&Ok(())), None);

        for (saved, pending) in [
            (json!({"reload_pending": true}), true),
            (json!({"reload_pending": "cannot restart chronyd: x"}), true),
            (json!({"reload_pending": false}), false),
            (json!({"reload_pending": ""}), false),
            (json!({"reload_pending": null}), false),
            (json!({}), false),
        ] {
            let st: St = serde_json::from_value(saved.clone()).unwrap();
            assert_eq!(st.reload_pending.is_some(), pending, "{saved}");
            assert_eq!(holds_records(&serde_json::to_value(&st).unwrap()), pending, "{saved}");
        }
    }

    /// What `p` holds, or the error reading it.
    fn holds(sys: &Sys, p: &str) -> String {
        std::fs::read_to_string(sys.path(p)).unwrap_or_else(|e| format!("<{e}>"))
    }

    /// Writes `original of <path>` at each of `paths`, folders made.
    fn originals(sys: &Sys, paths: &[&str]) {
        for p in paths {
            let real = sys.path(p);
            std::fs::create_dir_all(real.parent().unwrap()).unwrap();
            std::fs::write(real, format!("original of {p}\n")).unwrap();
        }
    }

    /// The backup the record of `path` names.
    fn recorded(st: &State, path: &str) -> String {
        st.files[path].backup.clone().unwrap()
    }

    /// backup-name-collision AC1 (#170): `/etc/a/b` and `/etc/a%b` have one
    /// first backup name. Managed in either order, by two owners, each gets
    /// its own backup, and releasing each puts back its own original.
    #[test]
    fn backup_name_collision_ac1_two_paths_with_one_flat_name_keep_their_own_originals() {
        for (first, second) in [("/etc/a/b", "/etc/a%b"), ("/etc/a%b", "/etc/a/b")] {
            let (_d, sys, _) = testing::sys();
            originals(&sys, &[first, second]);
            assert_eq!(backup_file(first).unwrap(), backup_file(second).unwrap(), "the names collide");
            let mut st = State::default();
            sync_files(&sys, &mut st, "one", &[DesiredFile::new(first, "lgp one\n", 0o644)], &mut Vec::new(), None).unwrap();
            sync_files(&sys, &mut st, "two", &[DesiredFile::new(second, "lgp two\n", 0o644)], &mut Vec::new(), None).unwrap();
            let (b1, b2) = (recorded(&st, first), recorded(&st, second));
            assert_eq!(b1, backup_file(first).unwrap(), "the first keeps the name lgp always used");
            assert_eq!(b2, format!("{}~1", backup_file(second).unwrap()));
            assert_eq!(holds(&sys, &b1), format!("original of {first}\n"));
            assert_eq!(holds(&sys, &b2), format!("original of {second}\n"));

            sync_files(&sys, &mut st, "one", &[], &mut Vec::new(), None).unwrap();
            assert_eq!(holds(&sys, first), format!("original of {first}\n"), "{first} then {second}");
            assert_eq!(holds(&sys, second), "lgp two\n", "still managed");
            sync_files(&sys, &mut st, "two", &[], &mut Vec::new(), None).unwrap();
            assert_eq!(holds(&sys, second), format!("original of {second}\n"), "{first} then {second}");
            assert!(std::fs::read_dir(sys.path(BACKUP_DIR)).unwrap().next().is_none(), "both backups dropped");
        }
        // One sync that manages both, and its dry run, pick the same two names.
        for dry_run in [true, false] {
            let (_d, mut sys, _) = testing::sys();
            originals(&sys, &["/etc/a/b", "/etc/a%b"]);
            sys.dry_run = dry_run;
            let mut st = State::default();
            let both = [DesiredFile::new("/etc/a/b", "x\n", 0o644), DesiredFile::new("/etc/a%b", "y\n", 0o644)];
            sync_files(&sys, &mut st, "one", &both, &mut Vec::new(), None).unwrap();
            assert_eq!(
                (recorded(&st, "/etc/a/b"), recorded(&st, "/etc/a%b")),
                (backup_file("/etc/a/b").unwrap(), format!("{}~1", backup_file("/etc/a/b").unwrap())),
                "dry run {dry_run}"
            );
        }
    }

    /// backup-name-collision AC2: a record names a backup that has gone
    /// missing. Another path never takes that name, so releasing the first
    /// leaves it (its backup is missing) instead of giving it the other's original.
    #[test]
    fn backup_name_collision_ac2_a_name_a_record_holds_is_taken_though_its_file_is_missing() {
        let (_d, sys, _) = testing::sys();
        originals(&sys, &["/etc/a%b"]);
        std::fs::create_dir_all(sys.path("/etc/a")).unwrap();
        std::fs::write(sys.path("/etc/a/b"), "lgp one\n").unwrap();
        let mut st = State::default();
        st.files.insert("/etc/a/b".into(), ManagedFile { owner: "one".into(), backup: Some(backup_file("/etc/a/b").unwrap()), link: None });
        assert!(!sys.path(backup_file("/etc/a/b").unwrap()).exists());

        sync_files(&sys, &mut st, "two", &[DesiredFile::new("/etc/a%b", "lgp two\n", 0o644)], &mut Vec::new(), None).unwrap();
        assert_eq!(recorded(&st, "/etc/a%b"), format!("{}~1", backup_file("/etc/a%b").unwrap()));
        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "one", &[], &mut changes, None).unwrap();
        assert_eq!(changes, ["left /etc/a/b as it is: its backup is missing"]);
        assert_eq!(holds(&sys, "/etc/a/b"), "lgp one\n");
        sync_files(&sys, &mut st, "two", &[], &mut Vec::new(), None).unwrap();
        assert_eq!(holds(&sys, "/etc/a%b"), "original of /etc/a%b\n");
    }

    /// backup-name-collision AC3: a folder (the gpp backups' at
    /// `backup_file("/gpp").unwrap()`) or a link at the first name is passed over for
    /// the next, and what it holds or points to is left as it is.
    #[test]
    fn backup_name_collision_ac3_a_folder_or_link_at_the_first_name_is_passed_over() {
        let (_d, mut sys, _) = testing::sys();
        let gpp = crate::state_paths::gpp_backup("/etc/x", 0).unwrap();
        std::fs::create_dir_all(sys.path(&gpp).parent().unwrap()).unwrap();
        std::fs::write(sys.path(&gpp), "a preference's backup\n").unwrap();
        assert_eq!(backup_file("/gpp").unwrap(), std::path::Path::new(&gpp).parent().unwrap().to_str().unwrap(), "the gpp folder is /gpp's first name");
        originals(&sys, &["/gpp", "/etc/x"]);
        std::fs::write(sys.path("/etc/target"), "not lgp's\n").unwrap();
        std::os::unix::fs::symlink(sys.path("/etc/target"), sys.path(backup_file("/etc/x").unwrap())).unwrap();
        let want = [DesiredFile::new("/gpp", "lgp\n", 0o644), DesiredFile::new("/etc/x", "lgp\n", 0o644)];

        // A dry run passes over them too, and makes no backup.
        sys.dry_run = true;
        let mut st = State::default();
        sync_files(&sys, &mut st, "one", &want, &mut Vec::new(), None).unwrap();
        for p in ["/gpp", "/etc/x"] {
            assert_eq!(recorded(&st, p), format!("{}~1", backup_file(p).unwrap()), "dry run");
            assert!(!sys.path(recorded(&st, p)).exists(), "a dry run writes nothing");
        }
        sys.dry_run = false;

        let mut st = State::default();
        sync_files(&sys, &mut st, "one", &want, &mut Vec::new(), None).unwrap();
        for p in ["/gpp", "/etc/x"] {
            assert_eq!(recorded(&st, p), format!("{}~1", backup_file(p).unwrap()));
            assert_eq!(holds(&sys, &recorded(&st, p)), format!("original of {p}\n"));
        }
        assert_eq!(holds(&sys, &gpp), "a preference's backup\n");
        assert_eq!(holds(&sys, "/etc/target"), "not lgp's\n", "not written through the link");

        sync_files(&sys, &mut st, "one", &[], &mut Vec::new(), None).unwrap();
        assert_eq!((holds(&sys, "/gpp"), holds(&sys, "/etc/x")), ("original of /gpp\n".into(), "original of /etc/x\n".into()));
        assert_eq!(holds(&sys, &gpp), "a preference's backup\n");
        assert!(std::fs::symlink_metadata(sys.path(backup_file("/etc/x").unwrap())).unwrap().file_type().is_symlink());
    }

    /// backup-name-collision (plan): when every backup name is taken the sync
    /// fails saying so, the file stays as it was and lgp does not manage it.
    #[test]
    fn backup_name_collision_with_no_free_name_the_file_is_left_unmanaged() {
        let (_d, sys, _) = testing::sys();
        originals(&sys, &["/etc/x"]);
        for name in crate::state_paths::backup_names("/etc/x").unwrap() {
            originals(&sys, &[&name]);
        }
        let mut st = State::default();
        let err = format!("{:#}", sync_files(&sys, &mut st, "one", &[DesiredFile::new("/etc/x", "lgp\n", 0o644)], &mut Vec::new(), None).unwrap_err());
        assert!(err.contains("no free name for a backup of /etc/x"), "{err}");
        assert!(st.files.is_empty());
        assert_eq!(holds(&sys, "/etc/x"), "original of /etc/x\n");
        assert_eq!(holds(&sys, &backup_file("/etc/x").unwrap()), format!("original of {}\n", backup_file("/etc/x").unwrap()), "no backup replaced");
    }

    /// backup-name-collision review: a file or a dangling link where the
    /// backup folder goes is an error naming the folder, not 1000 names taken.
    #[test]
    fn backup_name_collision_a_broken_backup_folder_is_named() {
        for broken in ["a file", "a dangling link"] {
            let (_d, sys, _) = testing::sys();
            originals(&sys, &["/etc/x"]);
            std::fs::create_dir_all(sys.path("/var/lib/lgp")).unwrap();
            if broken == "a file" {
                std::fs::write(sys.path(BACKUP_DIR), "x").unwrap();
            } else {
                std::os::unix::fs::symlink(sys.path("/nowhere"), sys.path(BACKUP_DIR)).unwrap();
            }
            let mut st = State::default();
            let err = format!("{:#}", sync_files(&sys, &mut st, "one", &[DesiredFile::new("/etc/x", "lgp\n", 0o644)], &mut Vec::new(), None).unwrap_err());
            assert!(err.contains(&format!("cannot create {}", sys.path(BACKUP_DIR).display())), "{broken}: {err}");
            assert!(!err.contains("no free name"), "{broken}: {err}");
            assert!(st.files.is_empty());
            assert_eq!(holds(&sys, "/etc/x"), "original of /etc/x\n");
        }
    }

    /// backup-name-collision review: a backup whose write fails part way (here
    /// the file size limit, in a process of its own) is removed, so no release
    /// ever restores half an original; the file stays unmanaged.
    #[test]
    fn backup_name_collision_a_failed_backup_write_leaves_no_partial_backup() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["state::tests::backup_name_collision_partial_write_alone", "--exact", "--ignored", "--test-threads=1", "--nocapture"])
            .env(PARTIAL_BACKUP_ENV, "1")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        // The marker, not only "1 passed": the child passes without checking when the variable is not set.
        assert!(out.status.success() && stdout.contains(PARTIAL_BACKUP_CHECKED), "{stdout}\n{stderr}");
    }

    /// Set for the child process the test above runs; without it the child checks nothing.
    const PARTIAL_BACKUP_ENV: &str = "LGP_TEST_PARTIAL_BACKUP";
    /// What the child prints once its checks have held.
    const PARTIAL_BACKUP_CHECKED: &str = "partial-backup checks held";

    /// Run alone by the test above: it lowers this process's file size limit.
    #[test]
    #[ignore = "run alone, in its own process, by backup_name_collision_a_failed_backup_write_leaves_no_partial_backup"]
    fn backup_name_collision_partial_write_alone() {
        if std::env::var_os(PARTIAL_BACKUP_ENV).is_none() {
            return;
        }
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/x"), vec![b'x'; 8192]).unwrap();
        // SAFETY: plain libc calls with a valid rlimit; this process runs this test alone.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
            limit.rlim_cur = 4096;
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        let mut st = State::default();
        let err = format!("{:#}", sync_files(&sys, &mut st, "one", &[DesiredFile::new("/etc/x", "lgp\n", 0o644)], &mut Vec::new(), None).unwrap_err());
        assert!(err.contains("cannot write the backup of /etc/x"), "{err}");
        assert!(std::fs::symlink_metadata(sys.path(backup_file("/etc/x").unwrap())).is_err(), "the partial backup is removed");
        assert!(st.files.is_empty());
        assert_eq!(std::fs::read(sys.path("/etc/x")).unwrap(), vec![b'x'; 8192]);
        println!("{PARTIAL_BACKUP_CHECKED}");
    }

    /// backup-name-collision AC4: the state an older lgp wrote names its
    /// backups at the first name; they are read from the record and restored.
    #[test]
    fn backup_name_collision_ac4_an_alpha8_state_releases_from_its_recorded_backups() {
        let (_d, sys, _) = testing::sys();
        sys.write_file(STATE_FILE, ALPHA8.as_bytes(), 0o600).unwrap();
        let mut st = State::load(&sys).unwrap();
        assert_eq!(recorded(&st, "/etc/krb5.conf"), "/var/lib/lgp/backup/etc%krb5.conf");
        originals(&sys, &["/var/lib/lgp/backup/etc%krb5.conf"]);
        std::fs::create_dir_all(sys.path("/etc/sssd")).unwrap();
        std::fs::write(sys.path("/etc/krb5.conf"), "lgp's krb5\n").unwrap();
        std::fs::write(sys.path("/etc/sssd/sssd.conf"), "lgp's sssd\n").unwrap();

        let mut changes = Vec::new();
        sync_files(&sys, &mut st, "join", &[], &mut changes, None).unwrap();
        assert_eq!(changes, ["restored original /etc/krb5.conf", "removed /etc/sssd/sssd.conf"]);
        assert_eq!(holds(&sys, "/etc/krb5.conf"), "original of /var/lib/lgp/backup/etc%krb5.conf\n");
        assert!(!sys.path("/var/lib/lgp/backup/etc%krb5.conf").exists(), "the backup dropped once restored");
    }

    /// backup-name-collision AC5: while both colliding paths are managed,
    /// `CseCtx::original` (what time.rs and updates.rs build from) gives each its own.
    #[test]
    fn backup_name_collision_ac5_a_cse_reads_each_file_s_own_original() {
        use lgp_core::defs::{Definitions, Settings};
        let mut h = crate::cse::testing::Harness::new();
        originals(&h.sys, &["/etc/a/b", "/etc/a%b"]);
        sync_files(&h.sys, &mut h.state, "one", &[DesiredFile::new("/etc/a/b", "lgp one\n", 0o644)], &mut Vec::new(), None).unwrap();
        sync_files(&h.sys, &mut h.state, "two", &[DesiredFile::new("/etc/a%b", "lgp two\n", 0o644)], &mut Vec::new(), None).unwrap();
        let ctx = crate::cse::CseCtx {
            sys: &h.sys,
            settings: Settings::new(Definitions::builtin(), &h.reg),
            state: &mut h.state,
            distro: &h.distro,
            cfg: Some(&h.cfg),
            directory: None,
            gpo_dirs: &h.gpo_dirs,
            user: None,
            target: &h.target,
            changes: Vec::new(),
            warnings: Vec::new(),
            items: Vec::new(),
            owner: "two".into(),
        };
        for p in ["/etc/a/b", "/etc/a%b"] {
            assert_eq!(ctx.original(p).unwrap().as_deref(), Some(format!("original of {p}\n").as_bytes()), "{p}");
        }
    }
}
