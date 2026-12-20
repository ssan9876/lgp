//! Which files SSSD reads its configuration from: the one rule join
//! (`sssd_set_up`), the group-name case (`cse::groups`) and the smart-card CA
//! database (`cse::certs`) use (AC4, issue #168). No other file lists
//! /etc/sssd/conf.d itself; a test below checks the crate for it.

use crate::sys::Sys;

/// SSSD's main configuration file.
pub const SSSD_CONF: &str = "/etc/sssd/sssd.conf";
/// SSSD's drop-in folder.
const SSSD_CONF_D: &str = "/etc/sssd/conf.d";

/// The files SSSD reads its configuration from, in SSSD's order:
/// /etc/sssd/sssd.conf if it exists, then the regular files in /etc/sssd/conf.d
/// whose names end in `.conf` and do not start with `.` (SSSD's snippet pattern
/// `^[^\.].*\.conf$`), sorted by name. Paths as the computer names them. Checked
/// against `sssctl config-check` on Rocky 9.9 (SSSD 2.9.9): it skips a folder
/// named `*.conf` and a hidden file, and reads a symbolic link to a file.
pub fn config_files(sys: &Sys) -> Vec<String> {
    let mut files: Vec<String> = sys.exists(SSSD_CONF).then(|| SSSD_CONF.to_owned()).into_iter().collect();
    let mut names: Vec<String> = std::fs::read_dir(sys.path(SSSD_CONF_D))
        .into_iter()
        .flatten()
        .flatten()
        // A symbolic link to a regular file is read too (sssctl config-check, SSSD 2.9.9).
        .filter(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".conf") && !n.starts_with('.'))
        .collect();
    names.sort();
    files.extend(names.into_iter().map(|n| format!("{SSSD_CONF_D}/{n}")));
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing;

    fn put(sys: &Sys, path: &str) {
        sys.write_file(path, b"[sssd]\n", 0o600).unwrap();
    }

    /// AC4: sssd.conf first, then the drop-ins SSSD reads, sorted by name;
    /// hidden files, other names and folders are not SSSD's configuration.
    #[test]
    fn ac4_config_files_are_sssd_conf_then_sorted_drop_ins() {
        let (_d, sys, _f) = testing::sys();
        assert_eq!(config_files(&sys), Vec::<String>::new());
        // A drop-in alone counts.
        put(&sys, "/etc/sssd/conf.d/50-site.conf");
        assert_eq!(config_files(&sys), ["/etc/sssd/conf.d/50-site.conf"]);
        put(&sys, "/etc/sssd/sssd.conf");
        put(&sys, "/etc/sssd/conf.d/10-a.conf");
        put(&sys, "/etc/sssd/conf.d/.20-hidden.conf");
        put(&sys, "/etc/sssd/conf.d/README");
        put(&sys, "/etc/sssd/conf.d/30-x.conf.rpmsave");
        std::fs::create_dir_all(sys.path("/etc/sssd/conf.d/40-dir.conf")).unwrap();
        assert_eq!(config_files(&sys), ["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/10-a.conf", "/etc/sssd/conf.d/50-site.conf"]);
        // A symbolic link to a file is read; one to a folder, or dangling, is not.
        std::os::unix::fs::symlink("../sssd.conf", sys.path("/etc/sssd/conf.d/20-link.conf")).unwrap();
        std::os::unix::fs::symlink("40-dir.conf", sys.path("/etc/sssd/conf.d/60-dir-link.conf")).unwrap();
        std::os::unix::fs::symlink("missing", sys.path("/etc/sssd/conf.d/70-dangling.conf")).unwrap();
        let files = config_files(&sys);
        assert_eq!(files, ["/etc/sssd/sssd.conf", "/etc/sssd/conf.d/10-a.conf", "/etc/sssd/conf.d/20-link.conf", "/etc/sssd/conf.d/50-site.conf"]);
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
