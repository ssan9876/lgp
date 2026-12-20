//! Which files SSSD reads its configuration from: the one rule join
//! (`sssd_set_up`), the group-name case (`cse::groups`) and the smart-card CA
//! database (`cse::certs`) use (AC4, issue #168). No other file lists
//! /etc/sssd/conf.d itself; a test below checks the crate for it.

use crate::sys::{Cmd, Sys};
use std::cell::OnceCell;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// SSSD's main configuration file.
pub const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
/// SSSD's drop-in folder.
const SSSD_CONF_D: &str = "/etc/sssd/conf.d";

/// The prefix of every drop-in lgp's own policies write to /etc/sssd/conf.d/
/// ([`crate::cse::certs::NTAUTH_CONF`], [`crate::cse::logon::FILE`]): Local Group
/// Policy can write them before join (and `lgp leave --keep-policy` can leave
/// them), and they are not the computer's SSSD setup ([`configured`]). Every
/// lgp drop-in there must use it.
pub const LGP_DROP_IN_PREFIX: &str = "90-lgp-";

/// The files SSSD reads its configuration from, in SSSD's order:
/// /etc/sssd/sssd.conf if it exists (whatever its owner and mode: SSSD refuses
/// to start rather than skip it, and it shows the computer's SSSD was set up),
/// then the regular files in /etc/sssd/conf.d whose names end in `.conf` and do
/// not start with `.` (SSSD's snippet pattern `^[^\.].*\.conf$`), sorted by
/// name, without those SSSD skips for their owner or mode ([`reads_drop_in`]).
/// Paths as the computer names them, byte for byte.
///
/// Checked with `sssctl config-check`: on Rocky 9.9 (SSSD 2.9.9) it skips a
/// folder named `*.conf` and a hidden file, and reads a symbolic link to a file.
pub fn config_files(sys: &Sys) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = sys.exists(SSSD_CONF).then(|| PathBuf::from(SSSD_CONF)).into_iter().collect();
    let version = OnceCell::new();
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(sys.path(SSSD_CONF_D))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            name.as_bytes().ends_with(b".conf") && !name.as_bytes().starts_with(b".")
        })
        // A symbolic link to a regular file is read too, with the file's owner and mode.
        .filter(|e| {
            std::fs::metadata(e.path()).is_ok_and(|m| {
                m.is_file()
                    && (passes_strict_check(m.uid(), m.gid(), m.mode())
                        || reads_drop_in(*version.get_or_init(|| sssd_version(sys)), m.uid(), m.gid(), m.mode()))
            })
        })
        .map(|e| e.file_name())
        .collect();
    names.sort();
    files.extend(names.into_iter().map(|n| Path::new(SSSD_CONF_D).join(n)));
    files
}

/// Whether `files` ([`config_files`]) hold an SSSD configuration of the
/// computer's own: any file but lgp's own drop-ins ([`LGP_DROP_IN_PREFIX`]).
pub fn configured(files: &[PathBuf]) -> bool {
    files.iter().any(|f| !f.file_name().is_some_and(|n| n.as_bytes().starts_with(LGP_DROP_IN_PREFIX.as_bytes())))
}

/// SSSD before 2.10's access check of a drop-in: owner and group root,
/// readable by its owner, no permission for group or others (the owner's write
/// and execute bits do not matter).
fn passes_strict_check(uid: u32, gid: u32, mode: u32) -> bool {
    uid == 0 && gid == 0 && mode & 0o7777 & !0o300 == 0o400
}

/// Whether SSSD of `version` (major, minor; `None` when not known) reads a
/// drop-in with this owner, group and mode, measured with `sssctl config-check`
/// one drop-in at a time beside a root:root 0600 sssd.conf:
/// - SSSD 2.9.9 (Rocky 9.9) skips a drop-in that fails [`passes_strict_check`]
///   ("did not pass access check. Skipping.") and reads the rest: 0600, 0400 and
///   0700 owned by root:root are read; 0200, 0640, 0644, 0604, and 0600 owned by
///   sssd or another user or group, are skipped.
/// - SSSD 2.10.1 (Debian 13), 2.12.0 (Ubuntu 26.04) and 2.13.1 (Rocky 10.3)
///   skip none: a drop-in they do not accept (readable by others; on 2.10.1 not
///   root:root; on 2.12 and 2.13 owned by another user or group than root or
///   sssd) makes them refuse the whole configuration ("File ownership and
///   permissions check failed"), so every drop-in counts.
///
/// An unknown version counts every drop-in, as SSSD 2.10 and later do.
fn reads_drop_in(version: Option<(u32, u32)>, uid: u32, gid: u32, mode: u32) -> bool {
    match version {
        Some(v) if v < (2, 10) => passes_strict_check(uid, gid, mode),
        _ => true,
    }
}

/// The installed SSSD's version from `sssd --version` (`2.9.9`), if it answers.
fn sssd_version(sys: &Sys) -> Option<(u32, u32)> {
    let out = sys.query(Cmd::new("sssd").args(["--version"])).ok().filter(|o| o.ok())?;
    let mut parts = out.stdout.lines().next()?.trim().split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing;
    use std::ffi::OsStr;

    fn put(sys: &Sys, path: &str) {
        sys.write_file(path, b"[sssd]\n", 0o600).unwrap();
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    /// AC4: sssd.conf first, then the drop-ins SSSD reads, sorted by name;
    /// hidden files, other names and folders are not SSSD's configuration.
    #[test]
    fn ac4_config_files_are_sssd_conf_then_sorted_drop_ins() {
        let (_d, sys, _f) = testing::sys();
        assert_eq!(config_files(&sys), Vec::<PathBuf>::new());
        // A drop-in alone counts.
        put(&sys, "/etc/sssd/conf.d/50-site.conf");
        assert_eq!(config_files(&sys), paths(&["/etc/sssd/conf.d/50-site.conf"]));
        put(&sys, "/etc/sssd/sssd.conf");
        put(&sys, "/etc/sssd/conf.d/10-a.conf");
        put(&sys, "/etc/sssd/conf.d/.20-hidden.conf");
        put(&sys, "/etc/sssd/conf.d/README");
        put(&sys, "/etc/sssd/conf.d/30-x.conf.rpmsave");
        std::fs::create_dir_all(sys.path("/etc/sssd/conf.d/40-dir.conf")).unwrap();
        assert_eq!(config_files(&sys), paths(&["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/10-a.conf", "/etc/sssd/conf.d/50-site.conf"]));
        // A symbolic link to a file is read; one to a folder, or dangling, is not.
        std::os::unix::fs::symlink("../sssd.conf", sys.path("/etc/sssd/conf.d/20-link.conf")).unwrap();
        std::os::unix::fs::symlink("40-dir.conf", sys.path("/etc/sssd/conf.d/60-dir-link.conf")).unwrap();
        std::os::unix::fs::symlink("missing", sys.path("/etc/sssd/conf.d/70-dangling.conf")).unwrap();
        let expected = paths(&["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/10-a.conf", "/etc/sssd/conf.d/20-link.conf", "/etc/sssd/conf.d/50-site.conf"]);
        assert_eq!(config_files(&sys), expected);
    }

    /// AC4 (issue #168 review): a drop-in whose name is not UTF-8 is listed by
    /// its real name, so that it can be read.
    #[test]
    fn ac4_a_drop_in_with_a_non_utf8_name_is_read_by_its_name() {
        let (_d, sys, _f) = testing::sys();
        let name = OsStr::from_bytes(b"50-caf\xe9.conf");
        std::fs::create_dir_all(sys.path(SSSD_CONF_D)).unwrap();
        std::fs::write(sys.path(SSSD_CONF_D).join(name), "[domain/corp]\ncase_sensitive = true\n").unwrap();
        let files = config_files(&sys);
        assert_eq!(files, [Path::new(SSSD_CONF_D).join(name)]);
        assert_eq!(sys.read_string_opt(&files[0]).unwrap().as_deref(), Some("[domain/corp]\ncase_sensitive = true\n"));
    }

    /// The access rule, as `sssctl config-check` measured it (see [`reads_drop_in`]).
    #[test]
    fn ac4_sssd_skips_drop_ins_by_owner_and_mode_only_before_2_10() {
        let (sssd_uid, sssd_gid) = (998, 997);
        let old = Some((2, 9));
        for (uid, gid, mode, read) in [
            (0, 0, 0o100600, true),
            (0, 0, 0o100400, true),
            (0, 0, 0o100700, true),
            (0, 0, 0o100200, false),
            (0, 0, 0o100640, false),
            (0, 0, 0o100644, false),
            (0, 0, 0o100604, false),
            (0, sssd_gid, 0o100600, false),
            (sssd_uid, sssd_gid, 0o100600, false),
            (sssd_uid, 0, 0o100600, false),
            (65534, 65534, 0o100600, false),
        ] {
            assert_eq!(reads_drop_in(old, uid, gid, mode), read, "2.9: {uid}:{gid} {mode:o}");
            for newer in [Some((2, 10)), Some((2, 12)), Some((2, 13)), Some((3, 0)), None] {
                assert!(reads_drop_in(newer, uid, gid, mode), "{newer:?}: {uid}:{gid} {mode:o}");
            }
        }
        assert!(!reads_drop_in(Some((1, 16)), 0, 0, 0o100644));
    }

    /// The installed SSSD's version decides: SSSD 2.9 skips a drop-in readable
    /// by others (and here, owned by the test's user), later ones read it.
    /// sssd.conf counts whatever its mode. `sssd --version` runs only for a
    /// drop-in the check before 2.10 refuses.
    #[test]
    fn ac4_config_files_skip_what_the_installed_sssd_skips() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file(SSSD_CONF, b"[sssd]\n", 0o644).unwrap();
        assert_eq!(config_files(&sys), paths(&[SSSD_CONF]));
        assert!(!fake.ran("sssd --version"), "{:?}", fake.commands());
        sys.write_file("/etc/sssd/conf.d/50-site.conf", b"[sssd]\n", 0o644).unwrap();
        fake.respond("sssd --version", 0, "2.9.9\n");
        assert_eq!(config_files(&sys), paths(&[SSSD_CONF]));
        fake.respond("sssd --version", 0, "2.12.0\n");
        assert_eq!(config_files(&sys), paths(&[SSSD_CONF, "/etc/sssd/conf.d/50-site.conf"]));
        // SSSD not installed, or an answer that does not read: every drop-in counts.
        fake.respond("sssd --version", 127, "");
        assert_eq!(config_files(&sys).len(), 2);
        fake.respond("sssd --version", 0, "unknown\n");
        assert_eq!(config_files(&sys).len(), 2);
    }

    /// SSSD is the computer's own with any file but lgp's own drop-ins.
    #[test]
    fn ac4_configured_by_any_file_but_lgps_drop_ins() {
        assert!(!configured(&[]));
        assert!(configured(&paths(&[SSSD_CONF])));
        assert!(configured(&paths(&["/etc/sssd/conf.d/50-site.conf"])));
        assert!(!configured(&paths(&["/etc/sssd/conf.d/90-lgp-logon.conf", "/etc/sssd/conf.d/90-lgp-ntauth.conf"])));
        assert!(configured(&paths(&["/etc/sssd/conf.d/90-lgp-logon.conf", "/etc/sssd/conf.d/91-site.conf"])));
    }

    /// AC4: only this module lists /etc/sssd/conf.d; every other place asks
    /// [`config_files`], so the rule for which SSSD files count is in one place.
    #[test]
    fn ac4_no_other_module_lists_sssd_conf_d() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        crate::compat_doc_tests::rust_files(&src, &mut files);
        let mut found = Vec::new();
        for f in files {
            let stem = f.file_stem().unwrap().to_string_lossy();
            if f.file_name().is_some_and(|n| n == "sssd_config.rs") || stem.ends_with("tests") {
                continue;
            }
            let code = crate::compat_doc_tests::non_test_code(&std::fs::read_to_string(&f).unwrap());
            for (i, line) in code.lines().enumerate() {
                if ["/etc/sssd/conf.d\"", "/etc/sssd/conf.d/\"", "/etc/sssd/conf.d/{", "SSSD_CONF_D"].iter().any(|s| line.contains(s)) {
                    found.push(format!("{}:{}: {}", f.display(), i + 1, line.trim()));
                }
            }
        }
        assert!(found.is_empty(), "list SSSD's configuration with sssd_config::config_files:\n{}", found.join("\n"));
    }
}
