//! Every path under `/var/lib/lgp`, lgp's records (docs/COMPATIBILITY.md
//! section 5, "State"). This module is the only code outside tests that names
//! the directory or [`STATE_DIR`]: a new state file gets a const or fn here and
//! an entry in [`DOCUMENTED`], which `compat_doc_tests` holds to the document
//! (issue #159: reading other modules' source for the paths they build missed
//! one form after another). Code elsewhere uses the items below, never the
//! directory joined with a name.
//!
//! `/etc/lgp` and `/run/lgp` are not here yet; the same pattern would fit them.

use crate::sys::Sys;
use anyhow::Result;

/// lgp's records. Outside this module only its tests name it; the rest of the
/// code creates and removes it with [`create_dir`] and [`remove_dir_if_empty`].
pub const STATE_DIR: &str = "/var/lib/lgp";

/// Every path under [`STATE_DIR`] as docs/COMPATIBILITY.md section 5 writes it,
/// with its placeholders (`<key>`, `<user>`); a folder ends in `/`. Each item
/// below names the entry it builds. Only the tests read it.
#[cfg(test)]
pub const DOCUMENTED: &[&str] = &[
    "/var/lib/lgp/state.json",
    "/var/lib/lgp/backup/",
    "/var/lib/lgp/backup/gpp",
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
pub const BACKUP_DIR: &str = "/var/lib/lgp/backup";

/// Copies of the files removePolicy Files preferences replaced ([`gpp_backup`]).
/// DOCUMENTED: `/var/lib/lgp/backup/gpp`.
pub const GPP_BACKUP_DIR: &str = "/var/lib/lgp/backup/gpp";

/// What a failed sync could not put back, kept for the admin ([`kept_file`]).
/// A folder of its own, because a sync writes backups at whatever name
/// [`backup_file`] makes of a managed path, so any name in the backup folder
/// may one day be a backup and be replaced. Nothing but `state::keep_copy` and
/// `state::set_aside` writes here, and both take only a name nothing has yet.
/// DOCUMENTED: `/var/lib/lgp/kept/`.
pub const KEPT_DIR: &str = "/var/lib/lgp/kept";

/// PAM, NSS, SSSD and the keytab as they were before the first join attempt,
/// kept until a join succeeds (`join::before_first_attempt`).
/// DOCUMENTED: `/var/lib/lgp/join-before.json`.
pub const PENDING_BEFORE: &str = "/var/lib/lgp/join-before.json";

/// The saved results, one [`rsop_file`] per principal. DOCUMENTED (its files):
/// `/var/lib/lgp/rsop/<key>.json`.
pub const RSOP_DIR: &str = "/var/lib/lgp/rsop";

/// The GPO scripts, [`machine_scripts`] and each [`user_scripts`]. DOCUMENTED
/// (its folders): `/var/lib/lgp/scripts/machine/`, `/var/lib/lgp/scripts/user/<user>/`.
pub const SCRIPTS_DIR: &str = "/var/lib/lgp/scripts";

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

/// The backup of the original of the managed file `path`. DOCUMENTED: in `/var/lib/lgp/backup/`.
pub fn backup_file(path: &str) -> String {
    format!("{BACKUP_DIR}/{}", flat(path))
}

/// The `i`th name (from 0) a kept copy of `path` may take.
/// DOCUMENTED: in `/var/lib/lgp/kept/`.
pub fn kept_file(path: &str, i: usize) -> String {
    let base = format!("{KEPT_DIR}/{}", flat(path));
    if i == 0 {
        base
    } else {
        format!("{base}.{i}")
    }
}

/// The `i`th name (from 0) a Files preference's backup named `base` may take.
/// DOCUMENTED: in `/var/lib/lgp/backup/gpp`.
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

/// Removes [`STATE_DIR`] if nothing is left in it (`lgp leave`); otherwise, or
/// on an error, leaves it.
pub fn remove_dir_if_empty(sys: &Sys) {
    let _ = std::fs::remove_dir(sys.path(STATE_DIR));
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn state_paths_each_item_builds_its_documented_entry() {
        // (what an item builds, the entry its doc comment names)
        let built = [
            (STATE_FILE.to_string(), "/var/lib/lgp/state.json"),
            (BACKUP_DIR.to_string(), "/var/lib/lgp/backup/"),
            (backup_file("/etc/ssh/ssh_config"), "/var/lib/lgp/backup/"),
            (GPP_BACKUP_DIR.to_string(), "/var/lib/lgp/backup/gpp"),
            (KEPT_DIR.to_string(), "/var/lib/lgp/kept/"),
            (kept_file("/etc/b.conf", 0), "/var/lib/lgp/kept/"),
            (kept_file("/etc/b.conf", 2), "/var/lib/lgp/kept/"),
            (PENDING_BEFORE.to_string(), "/var/lib/lgp/join-before.json"),
            (rsop_file("machine"), "/var/lib/lgp/rsop/<key>.json"),
            (rsop_file("user-jdoe"), "/var/lib/lgp/rsop/<key>.json"),
            (machine_scripts(), "/var/lib/lgp/scripts/machine/"),
            (manifest(&machine_scripts()), "/var/lib/lgp/scripts/machine/"),
            (user_scripts("jdoe"), "/var/lib/lgp/scripts/user/<user>/"),
            (manifest(&user_scripts("CORP\\j doe")), "/var/lib/lgp/scripts/user/<user>/"),
            (MACHINE_CCACHE.to_string(), "/var/lib/lgp/machine.ccache"),
            (WATCH_CCACHE.to_string(), "/var/lib/lgp/watch.ccache"),
        ];
        for (path, entry) in &built {
            assert!(DOCUMENTED.contains(entry), "{entry} is not in DOCUMENTED");
            assert!(names(entry, path), "{path} is not what {entry} names");
            assert!(path.starts_with(&format!("{STATE_DIR}/")), "{path}");
        }
        // Every entry has an item that builds it.
        for entry in DOCUMENTED {
            assert!(built.iter().any(|(_, e)| e == entry), "nothing here builds {entry}");
        }
        // The folders that hold documented entries hold them.
        for (dir, child) in [(RSOP_DIR, rsop_file("machine")), (SCRIPTS_DIR, machine_scripts()), (SCRIPTS_DIR, user_scripts("jdoe"))] {
            assert!(child.starts_with(&format!("{dir}/")), "{child} is not in {dir}");
        }
        // The check itself tells a wrong path.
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
        assert_eq!(kept_file("/etc/b.conf", 0), "/var/lib/lgp/kept/etc%b.conf");
        assert_eq!(kept_file("/etc/b.conf", 3), "/var/lib/lgp/kept/etc%b.conf.3");
        assert_eq!(gpp_backup("etc%x", 0), "/var/lib/lgp/backup/gpp/etc%x");
        assert_eq!(gpp_backup("etc%x", 2), "/var/lib/lgp/backup/gpp/etc%x~2");
    }
}
