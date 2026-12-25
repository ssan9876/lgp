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

/// Where pam-auth-update reads its profiles (Debian family).
pub const PAM_CONFIGS_DIR: &str = "/usr/share/pam-configs";

/// Control of the pam_faillock `preauth` line: a locked account is refused at once
/// (`auth_err`, what pam_faillock returns for it); anything else (the module or its
/// configuration missing or broken, a user it ignores) is ignored, so it can never
/// block a login by itself.
pub const FAILLOCK_PREAUTH_CONTROL: &str = "[success=ok auth_err=die default=ignore]";

/// Arguments every pam_faillock line lgp writes carries, on top of
/// `/etc/security/faillock.conf`: domain (SSSD) users are never counted or locked,
/// even when the file is missing. `even_deny_root` is never set, so root is never locked.
pub const FAILLOCK_ARGS: &str = "local_users_only";

/// Control of the pam_pwhistory line: a password in the history is refused
/// (`authtok_err`); a missing module, or a user it cannot look up, is ignored.
pub const PWHISTORY_CONTROL: &str = "[success=ok ignore=ignore user_unknown=ignore module_unknown=ignore default=die]";

/// The account lockout policy (Security Settings > Account Policies) on Debian, in
/// three pam-auth-update profiles that the Security Settings extension writes and
/// enables only while a lockout threshold applies. pam_faillock needs three places
/// in the auth stack and a profile has one priority and one type: `preauth` before
/// every module that checks a password (priority 1100, above pam_unix's 256 and
/// pam_sss's 128), `authfail` after all of them (priority 0, the last primary module,
/// just before pam_deny), and `authsucc`, which clears a user's failures, in the
/// Additional block that pam-auth-update puts after `requisite pam_deny` and
/// `required pam_permit`, so only a logon whose password was right reaches it.
/// There is no account line: pam_faillock in the account phase clears the failures
/// on every account check, cron's included, which would undo the threshold. Every
/// line is optional or guarded ([`FAILLOCK_PREAUTH_CONTROL`]).
pub const DEBIAN_FAILLOCK_PROFILE: (&str, &str) = (
    "lgp-faillock",
    "\
Name: Linux Group Policy (account lockout of local accounts: refuse locked accounts)
Default: no
Priority: 1100
Auth-Type: Primary
Auth:
\t[success=ok auth_err=die default=ignore]\tpam_faillock.so preauth local_users_only
",
);

/// See [`DEBIAN_FAILLOCK_PROFILE`]. Reached only after a module accepted the password.
pub const DEBIAN_FAILLOCK_AUTHSUCC_PROFILE: (&str, &str) = (
    "lgp-faillock-authsucc",
    "\
Name: Linux Group Policy (account lockout of local accounts: clear failures after a logon)
Default: no
Priority: 1100
Auth-Type: Additional
Auth:
\toptional\t\t\tpam_faillock.so authsucc local_users_only
",
);

/// See [`DEBIAN_FAILLOCK_PROFILE`]. Reached only when every module before it failed;
/// pam_deny refuses the logon after it whatever it returns.
pub const DEBIAN_FAILLOCK_AUTHFAIL_PROFILE: (&str, &str) = (
    "lgp-faillock-authfail",
    "\
Name: Linux Group Policy (account lockout of local accounts: count failed logons)
Default: no
Priority: 0
Auth-Type: Primary
Auth:
\toptional\t\t\tpam_faillock.so authfail local_users_only
",
);

/// The password history policy on Debian: pam_pwhistory before pam_unix (priority
/// 1000: after pam_pwquality's 1024, which then asks for the new password). When it
/// is the first password module it asks for the password itself (`Password-Initial`).
pub fn debian_pwhistory_profile(remember: u32) -> (&'static str, String) {
    (
        "lgp-pwhistory",
        format!(
            "Name: Linux Group Policy (password history)\nDefault: no\nPriority: 1000\nPassword-Type: Primary\nPassword:\n\
             \t{PWHISTORY_CONTROL}\tpam_pwhistory.so remember={remember} use_authtok\nPassword-Initial:\n\
             \t{PWHISTORY_CONTROL}\tpam_pwhistory.so remember={remember}\n"
        ),
    )
}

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

    /// The soak lab (docs/LAB.md, "Soak"): on Rocky 9 the service's journal had
    /// 455 lines an hour, 448 of them cyrus-sasl's "GSSAPI client step" at debug
    /// priority from the adcli and ldapsearch lgp runs. The service stores info
    /// and above; lgp logs to stderr, which journald stores at info.
    #[test]
    fn the_service_keeps_debug_lines_of_its_tools_out_of_the_journal() {
        let service: Vec<&str> = LGP_SERVICE.lines().skip_while(|l| *l != "[Service]").take_while(|l| *l != "[Install]").collect();
        assert!(service.contains(&"LogLevelMax=info"), "{service:?}");
        assert!(!LGP_SERVICE.contains("SyslogLevel=") && !LGP_SERVICE.contains("StandardError="), "lgp's stderr must stay at info");
    }

    /// The package one rpm dependency installs on `family`: the RHEL family takes the
    /// first name of "(a or b)" and what "(x if authselect)" names; SUSE takes the
    /// second name, and nothing of "(x if authselect)" (SUSE has no authselect).
    fn rpm_dependency_on(dep: &str, family: Family) -> Option<String> {
        let Some(inner) = dep.strip_prefix('(').and_then(|d| d.strip_suffix(')')) else {
            assert!(!dep.contains(' '), "{dep:?}: a plain dependency is one package name");
            return Some(dep.to_owned());
        };
        if let Some((rhel, suse)) = inner.split_once(" or ") {
            return Some(if family == Family::Suse { suse } else { rhel }.to_owned());
        }
        let (x, cond) = inner.split_once(" if ").unwrap_or_else(|| panic!("{dep:?}: neither (a or b) nor (x if authselect)"));
        assert_eq!(cond, "authselect", "{dep:?}");
        (family != Family::Suse).then(|| x.to_owned())
    }

    /// One .rpm for both families: zypper on openSUSE Leap 16 and Tumbleweed refused
    /// the plain RHEL names (no authselect, krb5-workstation or openldap-clients there).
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
        for family in [Family::RedHat, Family::Suse] {
            let mut join: Vec<String> = required_packages(family).into_iter().map(str::to_owned).collect();
            join.sort();
            let mut installed: Vec<String> = rpm.iter().filter_map(|d| rpm_dependency_on(d, family)).collect();
            installed.sort();
            assert_eq!(installed, join, "packaging/nfpm.yaml rpm depends must install what join installs on {family:?}");
        }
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

    /// The PAM lines of a pam-auth-update profile: (section, control, module and arguments).
    fn profile_lines(profile: &str) -> Vec<(String, String, String)> {
        let mut section = String::new();
        let mut out = Vec::new();
        for l in profile.lines() {
            match l.strip_prefix('\t') {
                Some(line) => {
                    let line = line.trim();
                    let (control, rest) = if line.starts_with('[') { line.split_at(line.find(']').unwrap() + 1) } else { line.split_once('\t').unwrap() };
                    out.push((section.clone(), control.to_owned(), rest.trim().to_owned()));
                }
                None => section = l.split(':').next().unwrap().to_owned(),
            }
        }
        out
    }

    fn priority(profile: &str) -> u32 {
        profile.lines().find_map(|l| l.strip_prefix("Priority: ")).unwrap().parse().unwrap()
    }

    #[test]
    fn account_policy_profiles_are_guarded_local_only_and_in_stack_order() {
        let (_, history) = debian_pwhistory_profile(24);
        let profiles = [DEBIAN_FAILLOCK_PROFILE.1, DEBIAN_FAILLOCK_AUTHFAIL_PROFILE.1, DEBIAN_FAILLOCK_AUTHSUCC_PROFILE.1, history.as_str()];
        for p in profiles {
            assert!(p.contains("\nDefault: no\n"), "enabled only by lgp, never by a package upgrade: {p}");
            assert!(!p.contains("even_deny_root") && !p.contains("root_unlock_time"), "root is never locked: {p}");
            let lines = profile_lines(p);
            assert!(!lines.is_empty());
            for (section, control, rest) in lines {
                // Optional, or a control that ignores a missing module and every unexpected result.
                assert!(
                    control == "optional" || control.contains("default=ignore") || control.contains("module_unknown=ignore"),
                    "{section}: {control} {rest}"
                );
                assert!(!control.contains("end"), "no jumps for pam-auth-update to rewrite");
                if rest.starts_with("pam_faillock.so") {
                    assert!(rest.split_whitespace().any(|a| a == FAILLOCK_ARGS), "domain users are never counted: {rest}");
                }
            }
        }
        assert_eq!(profile_lines(DEBIAN_FAILLOCK_PROFILE.1)[0].1, FAILLOCK_PREAUTH_CONTROL);
        // preauth before pam_unix (256), pam_sss (128) and every other password module; authfail after
        // all of them; pwhistory after pam_pwquality (1024) and before pam_unix.
        assert!(priority(DEBIAN_FAILLOCK_PROFILE.1) > 1024);
        assert_eq!(priority(DEBIAN_FAILLOCK_AUTHFAIL_PROFILE.1), 0);
        assert!((257..1024).contains(&priority(&history)));
        assert!(history.contains("pam_pwhistory.so remember=24 use_authtok\nPassword-Initial:\n"));
        assert!(history.ends_with("pam_pwhistory.so remember=24\n"), "the first password module asks for the password itself");
        // Failures are cleared only by a logon whose password was right: authsucc in the Additional
        // block (after pam_deny and pam_permit), never in the account phase, which cron runs too.
        assert!(DEBIAN_FAILLOCK_AUTHSUCC_PROFILE.1.contains("\nAuth-Type: Additional\n"));
        let succ = profile_lines(DEBIAN_FAILLOCK_AUTHSUCC_PROFILE.1);
        assert_eq!(succ.len(), 1);
        assert_eq!((succ[0].1.as_str(), succ[0].2.as_str()), ("optional", "pam_faillock.so authsucc local_users_only"));
        for p in profiles {
            assert!(!p.contains("Account"), "no pam_faillock account line: {p}");
        }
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
