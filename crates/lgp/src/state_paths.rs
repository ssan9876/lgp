//! Every path under `/var/lib/lgp`, lgp's records (docs/COMPATIBILITY.md
//! section 5, "State"). This module is the only code outside tests that names
//! the directory or [`STATE_DIR`]: a new state file gets an item here and an
//! entry in [`DOCUMENTED`], which `compat_doc_tests` holds to the document
//! (issue #159: reading other modules' source for the paths they build missed
//! one form after another). Its folders stay private: code elsewhere gets a
//! file's path, or asks this module to create, list or remove a folder, so it
//! has no folder to join a new name onto.
//!
//! A path derived from one of this module's paths is built here too: a
//! suffix, another name next to it or in it (issue #175). Outside this
//! module, the scan in `compat_doc_tests` refuses an item that builds a path
//! (or a name it is imported as) when it is the value:
//! - glued to other text by `format!`, `format_args!`, `write!`, `writeln!`
//!   (its placeholder, on either side, next to another placeholder or to
//!   any character but whitespace, an escape, a quote, a bracket (`()[]{}<>`),
//!   `,`, `;`, `!`, `?` and `=`, as in `"{}.prev"` or `"{}#{}"`; next to a
//!   `:` only when a letter, digit or one of `._-~%/@+` is on the `:`'s other
//!   side, as in `"FILE:{}"`; next to a `.` after it only when something but
//!   whitespace or the end follows the `.`; so `"in {}: ..."`, `"{}:{}: {}"`,
//!   `"<{}>"`, `"path={}"` and a sentence's closing `"{}."` are not glued)
//!   or `concat!`;
//! - that `.join`, `.with_extension`, `.with_file_name`, `.set_extension`,
//!   `.set_file_name`, `.push_str`, `.insert_str` or `.extend` is called on
//!   or given; that `.replace`, `.replacen` or `.concat` is called on; that
//!   `from_iter` is given (`Type::name(a, ..)` counts `a` as the receiver);
//! - on either side of a `+` or `+=`, unless it adds numbers (a number
//!   literal, or an operand ending in `.len()` or `.count()`); or taken by
//!   the placeholder that ends the string of a `format!` or `format_args!` on
//!   the left of one (also in `String::from(..)` or before `.to_owned()` or
//!   `.to_string()`), as an argument or a name the string captures, when what
//!   the `+` adds would glue to that placeholder in the string, or is no
//!   string literal (`format!("{STATE_FILE}") + ".bak"`, not
//!   `format!("cannot read {}", STATE_FILE) + ": "`).
//!
//! "The value" is an item outside the brackets of the receiver or argument
//! (`&rsop_file(key)?`, `STATE_FILE.to_string()`), or inside `Path::new`,
//! `PathBuf::from`, `String::from`, `OsStr::new`, `OsString::from` or
//! `sys.path` there, which hand on the path as it is; one passed along to
//! any other call is not (`out.extend(load(&rsop_file(key)?)?)`). In an
//! array or `vec!`, a direct element counts only when another element is a
//! string literal (`[STATE_FILE, ".bak"]`): an array of paths and other values
//! is taken for a list of paths (`paths.extend([STATE_FILE, WATCH_CCACHE])`),
//! so `[STATE_FILE, suffix].concat()` passes, as does a path given to
//! `.replace` (`"x/{}".replace("{}", STATE_FILE)`), taken for a message.
//!
//! There is no allowlist. And the builders refuse an argument that is not one
//! plain file-name [`component`], so none leaves its folder.
//!
//! The checks are plain searches and a table, so deliberate evasion (`concat!`
//! of the directory, a path bound to a variable first and derived from that,
//! `PathBuf::push`, `Path::parent` or `collect::<PathBuf>()` on a file's path,
//! an element of [`GUARDED`], a `format!` nested in the one before a `+`
//! (`format!("{}", format!("{STATE_FILE}")) + ".bak"`), a `format!` after a
//! `+` (`"x".to_owned() + &format!("{STATE_FILE}")`)) gets past them; that is accepted and left to
//! review. So is a `pub struct` here that hands out a path only through a trait impl
//! (`Default`, `Display`, `AsRef`). Macros, child modules and included
//! source files are refused.
//!
//! `/etc/lgp` and `/run/lgp` are not here yet; the same pattern would fit them.

use crate::sys::Sys;
use anyhow::{anyhow, bail, Context, Result};

/// lgp's records. Outside this module only tests name it; the rest of the
/// code creates and removes it with [`create_dir`] and [`remove_dir_if_empty`].
pub const STATE_DIR: &str = "/var/lib/lgp";

/// Every path under [`STATE_DIR`] as docs/COMPATIBILITY.md section 5 writes it,
/// with its placeholders (`<key>`, `<user>`); a folder ends in `/`. The test
/// `state_paths_each_item_builds_its_documented_entry` maps every public item
/// here to one of them. Only the tests read it.
#[cfg(test)]
pub const DOCUMENTED: &[&str] = &[
    "/var/lib/lgp/state.json",
    "/var/lib/lgp/backup/",
    "/var/lib/lgp/backup/gpp/",
    "/var/lib/lgp/kept/",
    "/var/lib/lgp/join-before.json",
    "/var/lib/lgp/rsop/<key>.json",
    "/var/lib/lgp/scripts/machine/",
    "/var/lib/lgp/scripts/user/<user>/",
    "/var/lib/lgp/machine.ccache",
    "/var/lib/lgp/watch.ccache",
];

/// The agent's state (`crate::state`). DOCUMENTED: `/var/lib/lgp/state.json`.
pub const STATE_FILE: &str = "/var/lib/lgp/state.json";

/// Originals of the files lgp replaced ([`backup_file`]). DOCUMENTED: `/var/lib/lgp/backup/`.
const BACKUP_DIR: &str = "/var/lib/lgp/backup";

/// Copies of the files removePolicy Files preferences replaced ([`gpp_backup`]).
/// DOCUMENTED: `/var/lib/lgp/backup/gpp/`.
const GPP_BACKUP_DIR: &str = "/var/lib/lgp/backup/gpp";

/// What a failed sync could not put back, kept for the admin ([`kept_names`]).
/// A folder of its own, because a sync writes backups at whatever name
/// [`backup_names`] makes of a managed path, so any name in the backup folder
/// may one day be a backup and be replaced. Nothing but `state::keep_copy` and
/// `state::set_aside` writes here, and both take only a name nothing has yet.
/// DOCUMENTED: `/var/lib/lgp/kept/`.
const KEPT_DIR: &str = "/var/lib/lgp/kept";

/// PAM, NSS, SSSD and the keytab as they were before the first join attempt,
/// kept until a join succeeds (`join::before_first_attempt`).
/// DOCUMENTED: `/var/lib/lgp/join-before.json`.
pub const PENDING_BEFORE: &str = "/var/lib/lgp/join-before.json";

/// The saved results, one [`rsop_file`] per principal. DOCUMENTED (its files):
/// `/var/lib/lgp/rsop/<key>.json`.
const RSOP_DIR: &str = "/var/lib/lgp/rsop";

/// The GPO scripts, [`machine_scripts`] and each [`user_scripts`]. DOCUMENTED
/// (its folders): `/var/lib/lgp/scripts/machine/`, `/var/lib/lgp/scripts/user/<user>/`.
const SCRIPTS_DIR: &str = "/var/lib/lgp/scripts";

/// The refreshes' credential cache. DOCUMENTED: `/var/lib/lgp/machine.ccache`.
pub const MACHINE_CCACHE: &str = "/var/lib/lgp/machine.ccache";

/// The change watch's own credential cache, so that a poll never rewrites the
/// cache a refresh is reading with (and needs no refresh lock).
/// DOCUMENTED: `/var/lib/lgp/watch.ccache`.
pub const WATCH_CCACHE: &str = "/var/lib/lgp/watch.ccache";

/// Folders a preference never writes or deletes in (`cse::gpp::fsops::refused`):
/// all of [`STATE_DIR`].
pub const GUARDED: &[&str] = &[STATE_DIR];

/// `name` when it is one plain file-name component: not empty, `.` or `..`,
/// and without `/` or NUL; otherwise an error naming it as `what`. Every name
/// a builder takes from its caller passes here, so that the path it builds
/// stays in the folder its DOCUMENTED entry names (issue #175).
fn component<'a>(what: &str, name: &'a str) -> Result<&'a str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        bail!("{what} {name:?} is not a plain file name");
    }
    Ok(name)
}

/// The result saved for `key` (`rsop::key_for`); refused when `key` is not
/// one plain [`component`]. DOCUMENTED: `/var/lib/lgp/rsop/<key>.json`.
pub fn rsop_file(key: &str) -> Result<String> {
    Ok(format!("{RSOP_DIR}/{}.json", component("result key", key)?))
}

/// The keys of every saved result ("machine", "user-jdoe", ...: each
/// [`rsop_file`] there), unsorted; none when the folder is not there. A
/// name whose key `rsop_file` refuses (`.json`, `..json`, `...json`) is no
/// result lgp wrote: it is passed over, so a stray one fails no refresh.
pub fn rsop_keys(sys: &Sys) -> Result<Vec<String>> {
    let dir = sys.path(RSOP_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("cannot list {}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(key) = name.strip_suffix(".json").filter(|k| component("result key", k).is_ok()) {
            out.push(key.to_owned());
        }
    }
    Ok(out)
}

/// A folder of GPO scripts. Only [`machine_scripts`] and [`user_scripts`]
/// make one, so what its methods build is in one of the two documented
/// script folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptsDir(String);

impl ScriptsDir {
    /// The folder's manifest. DOCUMENTED: in `/var/lib/lgp/scripts/machine/`,
    /// `/var/lib/lgp/scripts/user/<user>/`.
    pub fn manifest_file(&self) -> String {
        format!("{}/manifest.json", self.0)
    }

    /// The `n`th script (from 1) of the folder, `<phase>/NNN-<name>`; refused
    /// when `phase` or the file name is not one plain [`component`].
    /// DOCUMENTED: in `/var/lib/lgp/scripts/machine/`, `/var/lib/lgp/scripts/user/<user>/`.
    pub fn script_file(&self, phase: &str, n: usize, name: &str) -> Result<String> {
        let file = format!("{n:03}-{name}");
        Ok(format!("{}/{}/{}", self.0, component("script phase", phase)?, component("script file name", &file)?))
    }

    /// Removes the folder of each of `phases`, then the folder itself, each
    /// only if nothing is left in it; errors are ignored.
    pub fn remove_empty(&self, sys: &Sys, phases: &[&str]) {
        for phase in phases.iter().filter_map(|p| component("script phase", p).ok()) {
            let _ = std::fs::remove_dir(sys.path(format!("{}/{phase}", self.0)));
        }
        let _ = std::fs::remove_dir(sys.path(&self.0));
    }
}

/// The computer's scripts. DOCUMENTED: `/var/lib/lgp/scripts/machine/`.
pub fn machine_scripts() -> ScriptsDir {
    ScriptsDir(format!("{SCRIPTS_DIR}/machine"))
}

/// `user`'s scripts, characters other than letters, digits, `.`, `_`, `-` and
/// `@` made `_`; refused when `user` is not one plain [`component`] (the
/// error names the user). DOCUMENTED: `/var/lib/lgp/scripts/user/<user>/`.
pub fn user_scripts(user: &str) -> Result<ScriptsDir> {
    let user = component("user name", user).context("no user scripts")?;
    let safe: String = user.chars().map(|c| if c.is_ascii_alphanumeric() || "._-@".contains(c) { c } else { '_' }).collect();
    Ok(ScriptsDir(format!("{SCRIPTS_DIR}/user/{safe}")))
}

/// `path` as a name in a folder: without its leading `/`, each other `/` made `%`.
fn flat(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "%")
}

/// The backup of the original of the managed file `path`, the first of its
/// [`backup_names`]; refused when its [`flat`] name is not one plain
/// [`component`] (`path` is `/`, `/.`, `/..` or empty).
/// DOCUMENTED: in `/var/lib/lgp/backup/`.
pub fn backup_file(path: &str) -> Result<String> {
    let name = flat(path);
    component("backup name", &name).with_context(|| format!("no backup of {path:?}"))?;
    Ok(format!("{BACKUP_DIR}/{name}"))
}

/// How many names [`backup_names`] offers.
const BACKUP_NAMES: usize = 1000;

/// The names the backup of the original of `path` may take, in order:
/// [`backup_file`], then it with `~1`, `~2`, ... Two paths can share a
/// [`flat`] name (`/etc/a/b` and `/etc/a%b`, issue #170), and `backup/gpp` is
/// a folder, so `state` takes the first name that is free and records it.
/// Refused, as [`backup_file`] is, when `path` makes no plain name.
/// DOCUMENTED: in `/var/lib/lgp/backup/`.
pub fn backup_names(path: &str) -> Result<impl Iterator<Item = String>> {
    let base = backup_file(path)?;
    Ok((0..BACKUP_NAMES).map(move |i| if i == 0 { base.clone() } else { format!("{base}~{i}") }))
}

/// The error when every one of [`backup_names`] for `path` is taken (or,
/// when `path` makes no plain name, why it has none).
pub fn backups_full(path: &str) -> anyhow::Error {
    match backup_file(path) {
        Ok(first) => anyhow!("{BACKUP_DIR} has no free name for a backup of {path}: {first} and its {} next names are taken", BACKUP_NAMES - 1),
        Err(e) => e,
    }
}

/// The `i`th name (from 0) a kept copy of the file whose plain [`flat`] name
/// is `base` may take. DOCUMENTED: in `/var/lib/lgp/kept/`.
fn kept_file(base: &str, i: usize) -> String {
    if i == 0 {
        format!("{KEPT_DIR}/{base}")
    } else {
        format!("{KEPT_DIR}/{base}.{i}")
    }
}

/// The names a copy of `path` may take in the kept folder, in order, once the
/// folder is there: root's alone (0700, what it holds may be a user's file) and
/// a folder, not a link to one. Refused, before the folder is made, when the
/// [`flat`] name of `path` is not one plain [`component`] (`path` is `/`,
/// `/.`, `/..` or empty). DOCUMENTED: in `/var/lib/lgp/kept/`.
pub fn kept_names(sys: &Sys, path: &str) -> Result<impl Iterator<Item = String>> {
    use std::os::unix::fs::DirBuilderExt;
    let base = component("kept name", &flat(path)).with_context(|| format!("no kept copy of {path:?}"))?.to_string();
    let dir = sys.path(KEPT_DIR);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    if !std::fs::symlink_metadata(&dir).with_context(|| format!("cannot stat {}", dir.display()))?.is_dir() {
        bail!("{} is not a folder", dir.display());
    }
    Ok((0..1000).map(move |i| kept_file(&base, i)))
}

/// The error when every one of [`kept_names`] for `path` is taken.
pub fn kept_full(path: &str) -> anyhow::Error {
    anyhow!("{KEPT_DIR} already holds 1000 copies of {path}")
}

/// The longest name, in bytes, [`gpp_backup`] gives a backup before its `~i`.
const GPP_BACKUP_NAME_MAX: usize = 180;

/// The `i`th name (from 0) the backup of the file `path` a Files preference
/// replaced may take: `path` as a name ([`flat`]) cut to 180 bytes, then
/// `~i` after the first. Refused when that name is not one plain
/// [`component`] (`path` is `/`, `/.` or `/..`).
/// DOCUMENTED: in `/var/lib/lgp/backup/gpp/`.
pub fn gpp_backup(path: &str, i: usize) -> Result<String> {
    let mut base = flat(path);
    if base.len() > GPP_BACKUP_NAME_MAX {
        let cut = (0..=GPP_BACKUP_NAME_MAX).rev().find(|i| base.is_char_boundary(*i)).unwrap_or(0);
        base.truncate(cut);
    }
    let base = component("backup name", &base)?;
    Ok(if i == 0 { format!("{GPP_BACKUP_DIR}/{base}") } else { format!("{GPP_BACKUP_DIR}/{base}~{i}") })
}

/// The name kinit and `KRB5CCNAME` take for the credential cache `file`
/// ([`MACHINE_CCACHE`] or [`WATCH_CCACHE`]): `FILE:` and where it is on `sys`.
pub fn ccache_uri(sys: &Sys, file: &str) -> String {
    format!("FILE:{}", sys.path(file).display())
}

/// Creates [`STATE_DIR`] (and its parents) if it is not there.
pub fn create_dir(sys: &Sys) -> Result<()> {
    sys.create_dir_all(STATE_DIR)
}

/// Removes the backup and kept folders, each only if nothing is left in it
/// (once every managed file has been released); otherwise, or on an error,
/// leaves it: kept copies are the admin's to read and remove.
pub fn remove_backup_dirs_if_empty(sys: &Sys) {
    let _ = std::fs::remove_dir(sys.path(BACKUP_DIR));
    let _ = std::fs::remove_dir(sys.path(KEPT_DIR));
}

/// Removes the saved results and, with `scripts`, the scripts with all they
/// hold (`lgp leave`: each refresh writes them again; it keeps the scripts while
/// lgp-scripts.service may still be running the shutdown scripts); errors are
/// ignored.
pub fn remove_rsop_and_scripts(sys: &Sys, scripts: bool) {
    let _ = std::fs::remove_dir_all(sys.path(RSOP_DIR));
    if scripts {
        let _ = std::fs::remove_dir_all(sys.path(SCRIPTS_DIR));
    }
}

/// The warning of `lgp leave` when lgp-scripts.service was still running the
/// shutdown scripts after `minutes`, so that it kept the scripts
/// ([`remove_rsop_and_scripts`] without them): it names the folder that holds
/// the computer's and the users' scripts, which no other item hands out.
pub fn scripts_kept(minutes: u64) -> String {
    format!(
        "lgp-scripts.service was still stopping (running the shutdown scripts) after {minutes} minutes, so {SCRIPTS_DIR} was kept: \
         remove it once `systemctl is-active lgp-scripts.service` no longer says deactivating"
    )
}

/// Removes [`STATE_DIR`] if nothing is left in it (`lgp leave`); otherwise, or
/// on an error, leaves it.
pub fn remove_dir_if_empty(sys: &Sys) {
    let _ = std::fs::remove_dir(sys.path(STATE_DIR));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The public items that build no path: the directory itself, the list of
    /// entries, and what creates, lists or removes a folder or says it is full
    /// or kept.
    const BUILD_NO_PATH: &[&str] = &[
        "STATE_DIR",
        "DOCUMENTED",
        "GUARDED",
        "rsop_keys",
        "kept_full",
        "backups_full",
        "create_dir",
        "remove_backup_dirs_if_empty",
        "remove_rsop_and_scripts",
        "scripts_kept",
        "remove_dir_if_empty",
        "remove_empty",
    ];

    /// The public items that build a path, every one but [`BUILD_NO_PATH`]:
    /// what the scan in `compat_doc_tests` refuses to see derived from outside
    /// this module (issue #175).
    pub(crate) fn path_items() -> Vec<String> {
        public_items(include_str!("state_paths.rs")).into_iter().filter(|i| !BUILD_NO_PATH.contains(&i.as_str())).collect()
    }

    /// The names of the public items (`pub` const, static, fn; any `pub(..)`;
    /// a fn after any of `const`, `async`, `unsafe`, `extern "..."`) that
    /// `source` declares outside its test modules. Panics if it defines a
    /// macro or a child module there, inline or in a file: either could
    /// declare items no line here shows, and a child module reads the private
    /// folders.
    fn public_items(source: &str) -> Vec<String> {
        let code = crate::compat_doc_tests::non_test_code(source);
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!compact.contains("macro_rules!"), "state_paths.rs must not define macros: every path item is written out, so the item check sees it");
        assert!(!compact.contains("include!"), "state_paths.rs must not include! other files: every path item is written out here, so the item check sees it");
        for line in code.lines() {
            let mut rest = line.trim_start();
            while let Some(after) = rest.strip_prefix("#[").and_then(|r| r.split_once(']')).map(|(_, r)| r.trim_start()) {
                rest = after;
            }
            let rest = rest.strip_prefix("pub").map_or(rest, |r| if r.starts_with('(') { r.split_once(')').map_or("", |(_, r)| r) } else { r });
            assert!(!rest.trim_start().starts_with("mod "), "state_paths.rs must not declare modules but its tests: {}", line.trim());
        }
        let mut out = Vec::new();
        for line in code.lines() {
            let Some(rest) = line.trim_start().strip_prefix("pub") else { continue };
            let rest = if rest.starts_with('(') { rest.split_once(')').map_or("", |(_, r)| r) } else { rest };
            let mut words = rest.split_whitespace().peekable();
            let item = loop {
                match words.next() {
                    Some("async" | "unsafe") => {}
                    Some("extern") => {
                        words.next_if(|w| w.starts_with('"'));
                    }
                    Some("const") if words.peek().is_some_and(|w| matches!(*w, "fn" | "async" | "unsafe" | "extern")) => {}
                    Some("static") => break words.find(|w| *w != "mut"),
                    Some("const" | "fn") => break words.next(),
                    _ => break None,
                }
            };
            if let Some(item) = item {
                out.push(item.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect());
            }
        }
        out
    }

    /// Panics if `src` has a `state_paths/` folder, where files of child
    /// modules of this one would go.
    fn no_child_module_files(src: &std::path::Path) {
        let dir = src.join("state_paths");
        assert!(!dir.exists(), "state_paths.rs must not have child modules: remove {}", dir.display());
    }

    /// The message of the panic `f` makes, or `None` when it does not panic.
    fn panic_message(f: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
        let payload = std::panic::catch_unwind(f).err()?;
        payload.downcast_ref::<&str>().map(|m| m.to_string()).or_else(|| payload.downcast_ref::<String>().cloned())
    }

    /// Whether `path` is what the [`DOCUMENTED`] `entry` names: the path
    /// itself (a placeholder such as `<key>` standing for a non-empty name
    /// without `/`), or a path in it when it is a folder (ends in `/`).
    fn names(entry: &str, path: &str) -> bool {
        let segment = |pattern: &str, name: &str| match pattern.split_once('<').zip(pattern.split_once('>')) {
            Some(((before, _), (_, after))) => name.len() > before.len() + after.len() && name.starts_with(before) && name.ends_with(after),
            None => pattern == name,
        };
        let pattern: Vec<&str> = entry.trim_end_matches('/').split('/').collect();
        let parts: Vec<&str> = path.split('/').collect();
        let fits = parts.len() == pattern.len() || (parts.len() > pattern.len() && entry.ends_with('/'));
        fits && pattern.iter().zip(&parts).all(|(p, n)| segment(p, n))
    }

    /// Every public item of this module is in `built` (with what it builds and
    /// the DOCUMENTED entry that names it) or in [`BUILD_NO_PATH`], so a new
    /// path cannot leave the module without its entry (the gap of #85 and #159).
    #[test]
    fn state_paths_each_item_builds_its_documented_entry() {
        let (_d, sys, _f) = crate::sys::testing::sys();
        let kept: Vec<String> = kept_names(&sys, "/etc/b.conf").unwrap().take(3).collect();
        // A ccache_uri names a file on `sys`: its path is what follows `FILE:` and the root.
        let without_root = |uri: &str| {
            let real = uri.strip_prefix("FILE:").expect("a FILE: name");
            format!("/{}", std::path::Path::new(real).strip_prefix(sys.path("/")).expect("a file on sys").display())
        };
        // (item, what it builds, the entry that names it)
        let built: Vec<(&str, String, &str)> = vec![
            ("STATE_FILE", STATE_FILE.into(), "/var/lib/lgp/state.json"),
            ("backup_file", backup_file("/etc/ssh/ssh_config").unwrap(), "/var/lib/lgp/backup/"),
            ("backup_names", backup_names("/etc/ssh/ssh_config").unwrap().nth(2).unwrap(), "/var/lib/lgp/backup/"),
            ("gpp_backup", gpp_backup("/etc/x", 0).unwrap(), "/var/lib/lgp/backup/gpp/"),
            ("gpp_backup", gpp_backup("/etc/x", 2).unwrap(), "/var/lib/lgp/backup/gpp/"),
            ("kept_names", kept[0].clone(), "/var/lib/lgp/kept/"),
            ("kept_names", kept[2].clone(), "/var/lib/lgp/kept/"),
            ("PENDING_BEFORE", PENDING_BEFORE.into(), "/var/lib/lgp/join-before.json"),
            ("rsop_file", rsop_file("machine").unwrap(), "/var/lib/lgp/rsop/<key>.json"),
            ("rsop_file", rsop_file("user-jdoe").unwrap(), "/var/lib/lgp/rsop/<key>.json"),
            ("machine_scripts", machine_scripts().0, "/var/lib/lgp/scripts/machine/"),
            ("manifest_file", machine_scripts().manifest_file(), "/var/lib/lgp/scripts/machine/"),
            ("script_file", machine_scripts().script_file("Startup", 1, "setup.sh").unwrap(), "/var/lib/lgp/scripts/machine/"),
            ("user_scripts", user_scripts("jdoe").unwrap().0, "/var/lib/lgp/scripts/user/<user>/"),
            ("manifest_file", user_scripts("CORP\\j doe").unwrap().manifest_file(), "/var/lib/lgp/scripts/user/<user>/"),
            ("script_file", user_scripts("jdoe").unwrap().script_file("Logon", 12, "map.sh").unwrap(), "/var/lib/lgp/scripts/user/<user>/"),
            ("MACHINE_CCACHE", MACHINE_CCACHE.into(), "/var/lib/lgp/machine.ccache"),
            ("WATCH_CCACHE", WATCH_CCACHE.into(), "/var/lib/lgp/watch.ccache"),
            ("ccache_uri", without_root(&ccache_uri(&sys, MACHINE_CCACHE)), "/var/lib/lgp/machine.ccache"),
            ("ccache_uri", without_root(&ccache_uri(&sys, WATCH_CCACHE)), "/var/lib/lgp/watch.ccache"),
        ];
        no_child_module_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
        for item in public_items(include_str!("state_paths.rs")) {
            let listed = built.iter().any(|(i, _, _)| *i == item) || BUILD_NO_PATH.contains(&item.as_str());
            assert!(listed, "state_paths::{item} is public but this test does not map it to a DOCUMENTED entry");
        }
        for (item, path, entry) in &built {
            assert!(DOCUMENTED.contains(entry), "{item}: {entry} is not in DOCUMENTED");
            assert!(names(entry, path), "{item} builds {path}, which {entry} does not name");
        }
        for entry in DOCUMENTED {
            assert!(built.iter().any(|(_, _, e)| e == entry), "nothing here builds {entry}");
        }
        // The private folders hold what their items build.
        for (dir, child) in [
            (BACKUP_DIR, backup_file("/etc/a").unwrap()),
            (GPP_BACKUP_DIR, gpp_backup("/a", 0).unwrap()),
            (KEPT_DIR, kept[0].clone()),
            (RSOP_DIR, rsop_file("machine").unwrap()),
            (SCRIPTS_DIR, machine_scripts().0),
            (SCRIPTS_DIR, user_scripts("jdoe").unwrap().0),
        ] {
            assert!(child.starts_with(&format!("{dir}/")), "{child} is not in {dir}");
        }
    }

    /// The two halves of the check above fail on what they are there to catch.
    #[test]
    fn state_paths_check_fails_on_a_gap() {
        // A public item the table does not list is found, in any form.
        let source = "pub const NEW_FILE: &str = \"x\";\npub(crate) fn new_dir() -> String {}\nconst PRIVATE: &str = \"y\";\n\
                      pub static S: &str = \"z\";\n#[cfg(test)]\nmod tests {\n    pub fn t() {}\n}\n";
        assert_eq!(public_items(source), ["NEW_FILE", "new_dir", "S"]);
        let qualified = "pub async fn a() {}\npub unsafe fn b() {}\npub const fn c() -> &'static str { \"x\" }\n\
                         pub(crate) const unsafe extern \"C\" fn d() {}\npub extern \"C\" fn e() {}\npub static mut F: u8 = 0;\n";
        assert_eq!(public_items(qualified), ["a", "b", "c", "d", "e", "F"]);
        assert!(public_items(include_str!("state_paths.rs")).contains(&"rsop_file".to_string()));
        // A macro could declare a public item no line shows: the module may not define one.
        let with_macro = "macro_rules! probe { () => { pub const PROBE_MACRO: &str = \"/var/lib/lgp/macro.json\"; } }\nprobe!();\n";
        let message = panic_message(|| drop(public_items(with_macro))).expect("a macro passed");
        assert!(message.contains("must not define macros"), "{message}");
        // An included file is code no line here shows; include_str! and include_bytes! are data.
        for included in ["include!(\"state_paths_extra.rs\");\n", "std::include! (\"x.rs\");\n"] {
            let message = panic_message(|| drop(public_items(included))).unwrap_or_else(|| panic!("{included:?} passed"));
            assert!(message.contains("must not include!"), "{message}");
        }
        assert_eq!(public_items("const A: &str = include_str!(\"a\");\nconst B: &[u8] = include_bytes!(\"b\");\n"), Vec::<String>::new());
        // A child module can read the private folders: none is declared, inline
        // or file-backed, plain or public, with an attribute or not, ...
        for child in ["pub mod extra;\n", "mod extra;\n", "pub(crate) mod extra {\n    pub fn f() {}\n}\n", "#[path = \"x.rs\"] mod extra;\n"] {
            let message = panic_message(|| drop(public_items(child))).unwrap_or_else(|| panic!("{child:?} passed"));
            assert!(message.contains("must not declare modules"), "{message}");
        }
        assert_eq!(public_items("#[cfg(test)]\nmod tests {\n    pub fn t() {}\n}\n"), Vec::<String>::new());
        // ... and no state_paths/ folder holds one.
        let src = tempfile::tempdir().unwrap();
        no_child_module_files(src.path());
        std::fs::create_dir(src.path().join("state_paths")).unwrap();
        std::fs::write(src.path().join("state_paths/extra.rs"), "pub fn summary_file() -> String { String::new() }\n").unwrap();
        let message = panic_message(|| no_child_module_files(src.path())).expect("a state_paths/ folder passed");
        assert!(message.contains("must not have child modules"), "{message}");
        // A wrong path does not pass as an entry.
        for (path, entry) in [
            ("/var/lib/lgp/rsop/machine.toml", "/var/lib/lgp/rsop/<key>.json"),
            ("/var/lib/lgp/rsop/.json", "/var/lib/lgp/rsop/<key>.json"),
            ("/var/lib/lgp/state.json.1", "/var/lib/lgp/state.json"),
            ("/var/lib/lgp/state.json/x", "/var/lib/lgp/state.json"),
            ("/var/lib/lgp/scripts/user/jdoe", "/var/lib/lgp/scripts/machine/"),
            ("/var/lib/lgpx/backup/a", "/var/lib/lgp/backup/"),
        ] {
            assert!(!names(entry, path), "{path} passes as {entry}");
        }
    }

    /// Byte for byte the paths lgp built before they moved here (issue #159).
    #[test]
    fn state_paths_are_the_ones_lgp_always_wrote() {
        assert_eq!(rsop_file("user-j_doe").unwrap(), "/var/lib/lgp/rsop/user-j_doe.json");
        assert_eq!(machine_scripts().0, "/var/lib/lgp/scripts/machine");
        assert_eq!(user_scripts("CORP\\j doe@x").unwrap().0, "/var/lib/lgp/scripts/user/CORP_j_doe@x");
        assert_eq!(machine_scripts().manifest_file(), "/var/lib/lgp/scripts/machine/manifest.json");
        assert_eq!(backup_file("/etc/ssh/ssh_config").unwrap(), "/var/lib/lgp/backup/etc%ssh%ssh_config");
        // The first backup name is the one lgp always wrote (issue #170 added the rest).
        let names: Vec<String> = backup_names("/etc/a/b").unwrap().collect();
        assert_eq!(names[..3], ["/var/lib/lgp/backup/etc%a%b", "/var/lib/lgp/backup/etc%a%b~1", "/var/lib/lgp/backup/etc%a%b~2"]);
        assert_eq!(names.len(), BACKUP_NAMES);
        assert!(backups_full("/etc/a/b").to_string().contains("/var/lib/lgp/backup/etc%a%b and its 999 next names are taken"));
        let (_d, sys, _f) = crate::sys::testing::sys();
        let kept: Vec<String> = kept_names(&sys, "/etc/b.conf").unwrap().collect();
        assert_eq!((kept[0].as_str(), kept[3].as_str(), kept.len()), ("/var/lib/lgp/kept/etc%b.conf", "/var/lib/lgp/kept/etc%b.conf.3", 1000));
        assert_eq!(gpp_backup("/etc/x", 0).unwrap(), "/var/lib/lgp/backup/gpp/etc%x");
        assert_eq!(gpp_backup("/etc/x", 2).unwrap(), "/var/lib/lgp/backup/gpp/etc%x~2");
        assert_eq!(kept_full("/etc/b.conf").to_string(), "/var/lib/lgp/kept already holds 1000 copies of /etc/b.conf");
    }

    /// REV-state-paths-1 AC2: the script paths, the ccache names and the Files
    /// backups, built in cse/scripts.rs, ad/mod.rs and cse/gpp/files.rs until
    /// issue #175, are byte for byte what those built (their code, copied here).
    #[test]
    fn state_paths_derived_names_are_the_ones_lgp_built_before_175() {
        // cse/scripts.rs: `{dest}/{phase}/{n:03}-{base}` and `{dest}/manifest.json`.
        for (dir, dest) in [(machine_scripts(), "/var/lib/lgp/scripts/machine"), (user_scripts("CORP\\j doe").unwrap(), "/var/lib/lgp/scripts/user/CORP_j_doe")]
        {
            for (phase, n, base) in
                [("Startup", 1, "setup.sh"), ("Shutdown", 12, "bye"), ("Logon", 999, "a b.py"), ("Logoff", 1000, ".hidden"), ("Logon", 3, "")]
            {
                assert_eq!(dir.script_file(phase, n, base).unwrap(), format!("{dest}/{phase}/{n:03}-{base}"));
            }
            assert_eq!(dir.manifest_file(), format!("{dest}/manifest.json"));
        }
        // ad/mod.rs: `FILE:{}` of the file on `sys`.
        let (_d, sys, _f) = crate::sys::testing::sys();
        for file in [MACHINE_CCACHE, WATCH_CCACHE] {
            assert_eq!(ccache_uri(&sys, file), format!("FILE:{}", sys.path(file).display()));
        }
        // cse/gpp/files.rs: the path without its leading `/`, each `/` made `%`, cut to 180 bytes.
        let before = |path: &str, i: usize| {
            let mut base: String = path.trim_start_matches('/').replace('/', "%");
            if base.len() > 180 {
                let cut = (0..=180).rev().find(|i| base.is_char_boundary(*i)).unwrap_or(0);
                base.truncate(cut);
            }
            if i == 0 {
                format!("/var/lib/lgp/backup/gpp/{base}")
            } else {
                format!("/var/lib/lgp/backup/gpp/{base}~{i}")
            }
        };
        let long = format!("/srv/{}", "d/".repeat(147) + "file.txt");
        assert_eq!(long.len(), 307);
        // A 2-byte character across the 180-byte cut.
        let straddling = format!("/srv/{}é{}", "x".repeat(175), "y".repeat(120));
        for path in ["/srv/b", "/etc/ssh/ssh_config", "//double//slash", "/a%b", "/~1", long.as_str(), straddling.as_str()] {
            for i in [0, 1, 2, 17] {
                assert_eq!(gpp_backup(path, i).unwrap(), before(path, i), "{path} {i}");
            }
        }
        assert_eq!(gpp_backup(&long, 0).unwrap().len(), "/var/lib/lgp/backup/gpp/".len() + 180);
        assert_eq!(gpp_backup(&straddling, 0).unwrap().len(), "/var/lib/lgp/backup/gpp/".len() + 179);
    }

    /// REV-state-paths-1 AC3: a builder refuses a name that is not one plain
    /// file-name component, so none builds a path outside its documented entry.
    #[test]
    fn state_paths_builders_refuse_a_name_that_is_not_one_component() {
        for user in ["..", ".", "a/b", "", "a\0b", "/", "../machine"] {
            let e = user_scripts(user).expect_err(user);
            assert!(format!("{e:#}").contains(&format!("{user:?}")) && format!("{e:#}").contains("no user scripts"), "{e:#}");
        }
        for key in ["../x", "..", ".", "", "a/b", "x\0"] {
            assert!(rsop_file(key).is_err(), "{key:?}");
        }
        for path in ["/", "", "/.", "/..", "//", "/a\0b"] {
            assert!(gpp_backup(path, 0).is_err() && gpp_backup(path, 3).is_err(), "{path:?}");
        }
        let dir = machine_scripts();
        for (phase, name) in [("..", "x.sh"), (".", "x.sh"), ("", "x.sh"), ("Startup/..", "x.sh"), ("Startup", "a/b.sh"), ("Startup", "x\0")] {
            assert!(dir.script_file(phase, 1, name).is_err(), "{phase:?} {name:?}");
        }
        // Names that only look odd are plain components: lgp keeps building them as before.
        for user in ["...", ".x", "x.", "CORP\\j doe", "j@x"] {
            assert!(user_scripts(user).is_ok(), "{user:?}");
        }
        assert!(rsop_file("user-..").is_ok() && gpp_backup("/a/..", 0).is_ok());
    }

    /// REV-state-paths-derived-1 AC4 (#195): the backup and kept builders
    /// refuse a path that makes no plain name, as [`gpp_backup`] does, before
    /// the kept folder is made; for a path that does, their names are byte for
    /// byte what lgp built before (its code, copied here).
    #[test]
    fn state_paths_backup_and_kept_names_refuse_a_path_that_is_not_one_name() {
        let (_d, sys, _f) = crate::sys::testing::sys();
        for path in ["/", "/.", "/..", "", "//", "/a\0b"] {
            let e = backup_file(path).expect_err(path);
            assert!(format!("{e:#}").contains(&format!("no backup of {path:?}")) && format!("{e:#}").contains("not a plain file name"), "{e:#}");
            assert!(backup_names(path).is_err(), "{path:?}");
            assert!(backups_full(path).to_string().contains(&format!("{path:?}")), "{path:?}");
            let e = kept_names(&sys, path).err().unwrap_or_else(|| panic!("{path:?}"));
            assert!(format!("{e:#}").contains(&format!("no kept copy of {path:?}")), "{e:#}");
        }
        assert!(!sys.path(KEPT_DIR).exists(), "a refused path makes no kept folder");
        let flat = |path: &str| path.trim_start_matches('/').replace('/', "%");
        let long = format!("/srv/{}", "d/".repeat(147) + "file.txt");
        for path in ["/etc/issue", long.as_str(), "/a/..", "/etc/a%b"] {
            let base = format!("/var/lib/lgp/backup/{}", flat(path));
            assert_eq!(backup_file(path).unwrap(), base);
            let names: Vec<String> = backup_names(path).unwrap().collect();
            assert_eq!((names[0].clone(), names[1].clone(), names[999].clone()), (base.clone(), format!("{base}~1"), format!("{base}~999")));
            let kept: Vec<String> = kept_names(&sys, path).unwrap().collect();
            let base = format!("/var/lib/lgp/kept/{}", flat(path));
            assert_eq!((kept[0].clone(), kept[1].clone(), kept[999].clone()), (base.clone(), format!("{base}.1"), format!("{base}.999")));
        }
    }
}
