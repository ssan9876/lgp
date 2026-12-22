//! Every path under `/var/lib/lgp`, lgp's records (docs/COMPATIBILITY.md
//! section 5, "State"). This module is the only code outside tests that names
//! the directory or [`STATE_DIR`]: a new state file gets an item here and an
//! entry in [`DOCUMENTED`], which `compat_doc_tests` holds to the document
//! (issue #159: reading other modules' source for the paths they build missed
//! one form after another). Its folders stay private: code elsewhere gets a
//! file's path, or asks this module to create, list or remove a folder, so it
//! has no folder to join a new name onto.
//!
//! The checks are plain searches and a table, so deliberate evasion (`concat!`
//! of the directory, `with_file_name` on a file's path, an element of
//! [`GUARDED`]) gets past them; that is accepted and left to review. So is a
//! `pub struct` here that hands out a path only through a trait impl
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

/// The result saved for `key` (`rsop::key_for`). DOCUMENTED: `/var/lib/lgp/rsop/<key>.json`.
pub fn rsop_file(key: &str) -> String {
    format!("{RSOP_DIR}/{key}.json")
}

/// The keys of every saved result ("machine", "user-jdoe", ...: each
/// [`rsop_file`] there), unsorted; none when the folder is not there.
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
        if let Some(key) = name.strip_suffix(".json") {
            out.push(key.to_owned());
        }
    }
    Ok(out)
}

/// The computer's scripts. DOCUMENTED: `/var/lib/lgp/scripts/machine/`.
pub fn machine_scripts() -> String {
    format!("{SCRIPTS_DIR}/machine")
}

/// `user`'s scripts, characters other than letters, digits, `.`, `_`, `-` and
/// `@` made `_`. DOCUMENTED: `/var/lib/lgp/scripts/user/<user>/`.
pub fn user_scripts(user: &str) -> String {
    let safe: String = user.chars().map(|c| if c.is_ascii_alphanumeric() || "._-@".contains(c) { c } else { '_' }).collect();
    format!("{SCRIPTS_DIR}/user/{safe}")
}

/// The manifest in a scripts folder `dir` ([`machine_scripts`] or [`user_scripts`]).
/// DOCUMENTED: in `/var/lib/lgp/scripts/machine/`, `/var/lib/lgp/scripts/user/<user>/`.
pub fn manifest(dir: &str) -> String {
    format!("{dir}/manifest.json")
}

/// `path` as a name in a folder: without its leading `/`, each other `/` made `%`.
fn flat(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "%")
}

/// The backup of the original of the managed file `path`, the first of its
/// [`backup_names`]. DOCUMENTED: in `/var/lib/lgp/backup/`.
pub fn backup_file(path: &str) -> String {
    format!("{BACKUP_DIR}/{}", flat(path))
}

/// How many names [`backup_names`] offers.
const BACKUP_NAMES: usize = 1000;

/// The names the backup of the original of `path` may take, in order:
/// [`backup_file`], then it with `~1`, `~2`, ... Two paths can share a
/// [`flat`] name (`/etc/a/b` and `/etc/a%b`, issue #170), and `backup/gpp` is
/// a folder, so `state` takes the first name that is free and records it.
/// DOCUMENTED: in `/var/lib/lgp/backup/`.
pub fn backup_names(path: &str) -> impl Iterator<Item = String> {
    let base = backup_file(path);
    (0..BACKUP_NAMES).map(move |i| if i == 0 { base.clone() } else { format!("{base}~{i}") })
}

/// The error when every one of [`backup_names`] for `path` is taken.
pub fn backups_full(path: &str) -> anyhow::Error {
    anyhow!("{BACKUP_DIR} has no free name for a backup of {path}: {} and its {} next names are taken", backup_file(path), BACKUP_NAMES - 1)
}

/// The `i`th name (from 0) a kept copy of `path` may take.
/// DOCUMENTED: in `/var/lib/lgp/kept/`.
fn kept_file(path: &str, i: usize) -> String {
    let base = format!("{KEPT_DIR}/{}", flat(path));
    if i == 0 {
        base
    } else {
        format!("{base}.{i}")
    }
}

/// The names a copy of `path` may take in the kept folder, in order, once the
/// folder is there: root's alone (0700, what it holds may be a user's file) and
/// a folder, not a link to one. DOCUMENTED: in `/var/lib/lgp/kept/`.
pub fn kept_names(sys: &Sys, path: &str) -> Result<impl Iterator<Item = String>> {
    use std::os::unix::fs::DirBuilderExt;
    let dir = sys.path(KEPT_DIR);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    if !std::fs::symlink_metadata(&dir).with_context(|| format!("cannot stat {}", dir.display()))?.is_dir() {
        bail!("{} is not a folder", dir.display());
    }
    let path = path.to_string();
    Ok((0..1000).map(move |i| kept_file(&path, i)))
}

/// The error when every one of [`kept_names`] for `path` is taken.
pub fn kept_full(path: &str) -> anyhow::Error {
    anyhow!("{KEPT_DIR} already holds 1000 copies of {path}")
}

/// The `i`th name (from 0) a Files preference's backup named `base` may take.
/// DOCUMENTED: in `/var/lib/lgp/backup/gpp/`.
pub fn gpp_backup(base: &str, i: usize) -> String {
    if i == 0 {
        format!("{GPP_BACKUP_DIR}/{base}")
    } else {
        format!("{GPP_BACKUP_DIR}/{base}~{i}")
    }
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

/// Removes [`STATE_DIR`] if nothing is left in it (`lgp leave`); otherwise, or
/// on an error, leaves it.
pub fn remove_dir_if_empty(sys: &Sys) {
    let _ = std::fs::remove_dir(sys.path(STATE_DIR));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The public items that build no path: the directory itself, the list of
    /// entries, and what creates, lists or removes a folder or says it is full.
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
        "remove_dir_if_empty",
    ];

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
        // (item, what it builds, the entry that names it)
        let built: Vec<(&str, String, &str)> = vec![
            ("STATE_FILE", STATE_FILE.into(), "/var/lib/lgp/state.json"),
            ("backup_file", backup_file("/etc/ssh/ssh_config"), "/var/lib/lgp/backup/"),
            ("backup_names", backup_names("/etc/ssh/ssh_config").nth(2).unwrap(), "/var/lib/lgp/backup/"),
            ("gpp_backup", gpp_backup("etc%x", 0), "/var/lib/lgp/backup/gpp/"),
            ("gpp_backup", gpp_backup("etc%x", 2), "/var/lib/lgp/backup/gpp/"),
            ("kept_names", kept[0].clone(), "/var/lib/lgp/kept/"),
            ("kept_names", kept[2].clone(), "/var/lib/lgp/kept/"),
            ("PENDING_BEFORE", PENDING_BEFORE.into(), "/var/lib/lgp/join-before.json"),
            ("rsop_file", rsop_file("machine"), "/var/lib/lgp/rsop/<key>.json"),
            ("rsop_file", rsop_file("user-jdoe"), "/var/lib/lgp/rsop/<key>.json"),
            ("machine_scripts", machine_scripts(), "/var/lib/lgp/scripts/machine/"),
            ("manifest", manifest(&machine_scripts()), "/var/lib/lgp/scripts/machine/"),
            ("user_scripts", user_scripts("jdoe"), "/var/lib/lgp/scripts/user/<user>/"),
            ("manifest", manifest(&user_scripts("CORP\\j doe")), "/var/lib/lgp/scripts/user/<user>/"),
            ("MACHINE_CCACHE", MACHINE_CCACHE.into(), "/var/lib/lgp/machine.ccache"),
            ("WATCH_CCACHE", WATCH_CCACHE.into(), "/var/lib/lgp/watch.ccache"),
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
            (BACKUP_DIR, backup_file("/etc/a")),
            (GPP_BACKUP_DIR, gpp_backup("a", 0)),
            (KEPT_DIR, kept[0].clone()),
            (RSOP_DIR, rsop_file("machine")),
            (SCRIPTS_DIR, machine_scripts()),
            (SCRIPTS_DIR, user_scripts("jdoe")),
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
        assert_eq!(rsop_file("user-j_doe"), "/var/lib/lgp/rsop/user-j_doe.json");
        assert_eq!(machine_scripts(), "/var/lib/lgp/scripts/machine");
        assert_eq!(user_scripts("CORP\\j doe@x"), "/var/lib/lgp/scripts/user/CORP_j_doe@x");
        assert_eq!(manifest("/var/lib/lgp/scripts/machine"), "/var/lib/lgp/scripts/machine/manifest.json");
        assert_eq!(backup_file("/etc/ssh/ssh_config"), "/var/lib/lgp/backup/etc%ssh%ssh_config");
        // The first backup name is the one lgp always wrote (issue #170 added the rest).
        let names: Vec<String> = backup_names("/etc/a/b").collect();
        assert_eq!(names[..3], ["/var/lib/lgp/backup/etc%a%b", "/var/lib/lgp/backup/etc%a%b~1", "/var/lib/lgp/backup/etc%a%b~2"]);
        assert_eq!(names.len(), BACKUP_NAMES);
        assert!(backups_full("/etc/a/b").to_string().contains("/var/lib/lgp/backup/etc%a%b and its 999 next names are taken"));
        assert_eq!(kept_file("/etc/b.conf", 0), "/var/lib/lgp/kept/etc%b.conf");
        assert_eq!(kept_file("/etc/b.conf", 3), "/var/lib/lgp/kept/etc%b.conf.3");
        assert_eq!(gpp_backup("etc%x", 0), "/var/lib/lgp/backup/gpp/etc%x");
        assert_eq!(gpp_backup("etc%x", 2), "/var/lib/lgp/backup/gpp/etc%x~2");
        assert_eq!(kept_full("/etc/b.conf").to_string(), "/var/lib/lgp/kept already holds 1000 copies of /etc/b.conf");
    }
}
