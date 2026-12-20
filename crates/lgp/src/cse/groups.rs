//! Group names as NSS reports them, for CSEs that write group names into
//! config files (sshd `AllowGroups`, sudoers `%group`).
//!
//! Admins type AD group names in GPMC as AD shows them ("Linux Admins"), but
//! SSSD reports AD names in lower case by default, and sshd compares group
//! names case-sensitively: the name as typed matches nobody and locks every
//! user out. So each name is written the way NSS returns it.

use crate::sssd_config;
use crate::sys::{Cmd, Sys};

/// How SSSD's `case_sensitive` option treats names. Unset means `false` for
/// the AD provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    /// No SSSD configuration: names are local and kept as typed.
    NoSssd,
    /// SSSD lower-cases names (the AD default).
    Lower,
    /// SSSD keeps the case it got from AD (`true` or `preserving`).
    Kept,
}

pub struct GroupNames<'a> {
    sys: &'a Sys,
    case: Case,
}

impl<'a> GroupNames<'a> {
    pub fn new(sys: &'a Sys) -> Self {
        Self { sys, case: sssd_case(sys) }
    }

    /// The name NSS reports for `typed`. A name NSS does not know (SSSD
    /// offline, a typo, a pattern) is lower-cased when SSSD lower-cases names,
    /// since that is the only spelling that can ever match; a warning says so.
    pub fn canonical(&self, typed: &str, warnings: &mut Vec<String>) -> String {
        let typed = typed.trim();
        let pattern = typed.contains(['*', '?']);
        if !pattern {
            if let Some(name) = self.lookup(typed) {
                return name;
            }
        }
        let fallback = if self.case == Case::Lower { typed.to_lowercase() } else { typed.to_owned() };
        if !pattern {
            let how = if fallback == typed { "kept as typed".to_owned() } else { format!("written as {fallback:?} because SSSD reports names in lower case") };
            warnings.push(format!("group {typed:?} is not known to NSS (getent group); {how}"));
        }
        fallback
    }

    fn lookup(&self, name: &str) -> Option<String> {
        nss_name(self.sys, "group", name)
    }
}

/// The name NSS reports for `name` in `database` (`group` or `passwd`), or
/// `None` if NSS does not know it. With SSSD this is the spelling to write into
/// config files and `/etc/group` (often lower case, sometimes `name@domain`).
pub fn nss_name(sys: &Sys, database: &str, name: &str) -> Option<String> {
    let out = sys.query(Cmd::new("getent").args([database, name]).timeout_secs(30)).ok()?;
    if !out.ok() {
        return None;
    }
    let found = out.stdout.lines().next()?.split(':').next()?.trim();
    (!found.is_empty()).then(|| found.to_owned())
}

/// How SSSD treats names, from every file SSSD reads its configuration from
/// ([`sssd_config::config_files`], AC4), lgp's own drop-ins included, the last
/// `case_sensitive` winning. Without a configuration of the computer's own
/// (lgp's drop-ins alone: [`sssd_config::configured`]) there is no SSSD domain,
/// and names are local.
fn sssd_case(sys: &Sys) -> Case {
    let files = sssd_config::config_files(sys);
    if !sssd_config::configured(&files) {
        return Case::NoSssd;
    }
    let texts: Vec<String> = files.iter().filter_map(|f| sys.read_string_opt(f).ok().flatten()).collect();
    let mut case = Case::Lower;
    for line in texts.iter().flat_map(|t| t.lines()) {
        let Some((key, value)) = line.split_once('=') else { continue };
        if key.trim() == "case_sensitive" {
            case = if value.trim().eq_ignore_ascii_case("false") { Case::Lower } else { Case::Kept };
        }
    }
    case
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing;

    #[test]
    fn resolved_names_come_from_nss() {
        let (_d, sys, fake) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc/sssd")).unwrap();
        std::fs::write(sys.path("/etc/sssd/sssd.conf"), "[domain/corp]\nid_provider = ad\n").unwrap();
        fake.respond("getent group Linux Admins", 0, "linux admins:*:1668600512:jdoe\n");
        fake.respond("getent group Missing Group", 2, "");
        let names = GroupNames::new(&sys);
        let mut w = Vec::new();
        assert_eq!(names.canonical("Linux Admins", &mut w), "linux admins");
        assert!(w.is_empty());
        assert_eq!(names.canonical("Missing Group", &mut w), "missing group");
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("\"Missing Group\"") && w[0].contains("lower case"), "{w:?}");
        assert_eq!(names.canonical("Admin*", &mut w), "admin*");
        assert_eq!(w.len(), 1, "patterns are not looked up or warned about");
    }

    #[test]
    fn case_kept_without_sssd_or_when_case_sensitive() {
        let (_d, sys, fake) = testing::sys();
        fake.respond("getent group", 2, "");
        let mut w = Vec::new();
        assert_eq!(GroupNames::new(&sys).canonical("Ops Team", &mut w), "Ops Team");
        assert!(w[0].contains("kept as typed"));

        std::fs::create_dir_all(sys.path("/etc/sssd/conf.d")).unwrap();
        std::fs::write(sys.path("/etc/sssd/sssd.conf"), "[domain/corp]\n").unwrap();
        std::fs::write(sys.path("/etc/sssd/conf.d/10-case.conf"), "[domain/corp]\ncase_sensitive = Preserving\n").unwrap();
        assert_eq!(GroupNames::new(&sys).canonical("Ops Team", &mut w), "Ops Team");
    }

    /// AC4 (issue #168): the case comes from every file SSSD reads
    /// ([`sssd_config::config_files`]): a drop-in alone counts, lgp's own
    /// drop-ins are read once the computer has a configuration of its own, and
    /// a hidden file or a folder is not. lgp's drop-ins alone are no SSSD
    /// domain: names stay as typed (the review of #168).
    #[test]
    fn ac4_sssd_case_reads_the_files_sssd_reads() {
        let (_d, sys, _fake) = testing::sys();
        let put = |p: &str, text: &str| sys.write_file(p, text.as_bytes(), 0o600).unwrap();
        put("/etc/sssd/conf.d/.10-hidden.conf", "[domain/corp]\ncase_sensitive = true\n");
        std::fs::create_dir_all(sys.path("/etc/sssd/conf.d/20-folder.conf")).unwrap();
        assert_eq!(sssd_case(&sys), Case::NoSssd);
        put("/etc/sssd/conf.d/90-lgp-logon.conf", "[domain/corp]\nad_access_filter = (cn=x)\n");
        put("/etc/sssd/conf.d/90-lgp-ntauth.conf", "[pam]\npam_cert_db_path = /etc/sssd/pki/lgp-ntauth.pem\n");
        assert_eq!(sssd_case(&sys), Case::NoSssd, "lgp's drop-ins alone");
        put("/etc/sssd/conf.d/50-site.conf", "[domain/corp]\nid_provider = ad\n");
        assert_eq!(sssd_case(&sys), Case::Lower);
        put("/etc/sssd/conf.d/90-lgp-logon.conf", "[domain/corp]\ncase_sensitive = true\n");
        assert_eq!(sssd_case(&sys), Case::Kept, "lgp's drop-in is read beside the computer's");
        put("/etc/sssd/conf.d/50-site.conf", "[domain/corp]\ncase_sensitive = true\n");
        put("/etc/sssd/conf.d/90-lgp-logon.conf", "[domain/corp]\nad_access_filter = (cn=x)\n");
        assert_eq!(sssd_case(&sys), Case::Kept, "a drop-in alone");
    }
}
