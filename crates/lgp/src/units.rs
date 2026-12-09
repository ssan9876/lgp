//! Files lgp installs at join time.
//!
//! The systemd units are real files under `packaging/systemd/`: the .deb and
//! .rpm install them to [`PACKAGE_UNIT_DIR`], and `lgp join` writes the same
//! text to [`JOIN_UNIT_DIR`] only on tarball installs, where they are missing.

/// Where the .deb and .rpm put the units (owned by the package manager).
pub const PACKAGE_UNIT_DIR: &str = "/usr/lib/systemd/system";
/// Where `lgp join` writes the units when no package provides them.
pub const JOIN_UNIT_DIR: &str = "/etc/systemd/system";
pub const DEBIAN_PAM_PROFILE_PATH: &str = "/usr/share/pam-configs/lgp";

/// Computer policy: applied at boot (before startup scripts), then refreshed
/// in the background every 90 minutes plus a random offset, like Windows.
pub const LGP_SERVICE: &str = include_str!("../../../packaging/systemd/lgp.service");

/// Computer startup and shutdown scripts from GPOs.
pub const SCRIPTS_SERVICE: &str = include_str!("../../../packaging/systemd/lgp-scripts.service");

/// The units by file name.
pub const UNITS: [(&str, &str); 2] = [("lgp.service", LGP_SERVICE), ("lgp-scripts.service", SCRIPTS_SERVICE)];

/// pam_exec hook for user policy and logon/logoff scripts. Optional: a
/// failure never blocks a login, and neither does a missing /usr/sbin/lgp
/// after the package was removed.
pub const PAM_LINE: &str = "session     optional      pam_exec.so quiet /usr/sbin/lgp pam";

/// pam_env for the variables of the Environment policy
/// ([`crate::cse::environment::PAM_ENV_FILE`]), so ssh commands, su and cron see
/// them like a Windows system variable. Session phase, as Debian's own sshd, su,
/// login and cron stacks use pam_env; optional, so it can never block a login.
pub const PAM_ENV_LINE: &str = "session     optional      pam_env.so readenv=1 envfile=/etc/lgp/environment";

pub const DEBIAN_PAM_PROFILE: &str = "\
Name: Linux Group Policy (user policy, environment, logon and logoff scripts)
Default: yes
Priority: 0
Session-Type: Additional
Session:
\toptional\t\t\tpam_env.so readenv=1 envfile=/etc/lgp/environment
\toptional\t\t\tpam_exec.so quiet /usr/sbin/lgp pam
";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::environment::PAM_ENV_FILE;
    use crate::distro::Family;
    use crate::join::{required_packages, DEB_JOIN_ONLY};

    const NFPM: &str = include_str!("../../../packaging/nfpm.yaml");
    const PREREMOVE: &str = include_str!("../../../packaging/scripts/preremove.sh");

    /// The `depends:` list under `overrides: <format>:` in nfpm.yaml.
    fn nfpm_depends(format: &str) -> Vec<String> {
        let mut lines = NFPM.lines().skip_while(|l| *l != "overrides:").skip_while(|l| l.trim_end() != format!("  {format}:"));
        lines.by_ref().find(|l| l.trim() == "depends:").unwrap_or_else(|| panic!("no depends for {format} in nfpm.yaml"));
        lines.map_while(|l| l.strip_prefix("      - ")).map(|p| p.trim().to_owned()).collect()
    }

    #[test]
    fn ac2_packages_ship_the_units_join_writes() {
        for (name, text) in UNITS {
            assert!(NFPM.contains(&format!("src: packaging/systemd/{name}\n    dst: {PACKAGE_UNIT_DIR}/{name}\n")), "{name} is not in nfpm.yaml");
            assert!(text.contains("ExecStart=/usr/sbin/lgp ") && text.ends_with("WantedBy=multi-user.target\n"));
        }
        assert!(NFPM.contains(&format!("dst: {}\n", crate::config::INSTALLED_BINARY)));
    }

    #[test]
    fn ac4_package_dependencies_are_what_join_installs() {
        let deb = nfpm_depends("deb");
        let rpm = nfpm_depends("rpm");
        assert!(!deb.is_empty() && !rpm.is_empty());
        let mut deb_and_join_only: Vec<String> = deb.iter().cloned().chain(DEB_JOIN_ONLY.iter().map(|p| p.to_string())).collect();
        deb_and_join_only.sort();
        let mut join_deb: Vec<String> = required_packages(Family::Debian).into_iter().map(str::to_owned).collect();
        join_deb.sort();
        assert_eq!(deb_and_join_only, join_deb, "packaging/nfpm.yaml deb depends + DEB_JOIN_ONLY must equal what join installs on Debian");
        let mut join_rpm: Vec<String> = required_packages(Family::RedHat).into_iter().map(str::to_owned).collect();
        join_rpm.sort();
        let mut rpm = rpm;
        rpm.sort();
        assert_eq!(rpm, join_rpm, "packaging/nfpm.yaml rpm depends must equal what join installs on RHEL");
        assert!(NFPM.contains("recommends:\n  - nftables\n"), "nftables is a weak dependency (only the firewall policy needs it)");
    }

    /// Only the script's text. What it does on removal (the warning, exit 0, the
    /// systemctl calls, logins afterwards) is checked by packaging/smoke-test.sh.
    #[test]
    fn ac5_preremove_text_names_the_join_config_has_no_set_e_and_stops_only_the_daemon() {
        assert!(PREREMOVE.contains(crate::config::CONFIG_PATH), "prerm must look for the join config");
        assert!(PREREMOVE.contains("lgp leave"));
        assert!(PREREMOVE.trim_end().ends_with("exit 0"));
        assert!(!PREREMOVE.lines().any(|l| l.trim_start().starts_with("set -e")), "prerm must not stop on the first failing command");
        assert!(PREREMOVE.contains("systemctl disable lgp.service lgp-scripts.service "));
        // Stopping lgp-scripts.service would run the computer shutdown scripts.
        let stops: Vec<&str> = PREREMOVE.lines().filter(|l| l.contains("systemctl stop")).collect();
        assert_eq!(stops, ["        systemctl stop lgp.service >/dev/null 2>&1 || true"]);
    }

    #[test]
    fn pam_lines_are_optional_session_lines() {
        for line in [PAM_LINE, PAM_ENV_LINE] {
            assert_eq!(line.split_whitespace().take(2).collect::<Vec<_>>(), ["session", "optional"], "{line}");
        }
        assert!(PAM_ENV_LINE.ends_with(&format!(" envfile={PAM_ENV_FILE}")));
        // The Debian profile carries the same two modules, pam_env first, each optional.
        let session: Vec<&str> = DEBIAN_PAM_PROFILE.split_once("Session:\n").unwrap().1.lines().collect();
        assert_eq!(session.len(), 2);
        for (got, want) in session.iter().zip([PAM_ENV_LINE, PAM_LINE]) {
            assert_eq!(got.split_whitespace().collect::<Vec<_>>(), want.split_whitespace().skip(1).collect::<Vec<_>>());
        }
    }
}
