//! Files lgp installs at join time.

pub const LGP_SERVICE_PATH: &str = "/etc/systemd/system/lgp.service";
pub const SCRIPTS_SERVICE_PATH: &str = "/etc/systemd/system/lgp-scripts.service";
pub const DEBIAN_PAM_PROFILE_PATH: &str = "/usr/share/pam-configs/lgp";

/// Computer policy: applied at boot (before startup scripts), then refreshed
/// in the background every 90 minutes plus a random offset, like Windows.
pub const LGP_SERVICE: &str = "\
[Unit]
Description=Linux Group Policy client
Wants=network-online.target
After=network-online.target sssd.service time-sync.target

[Service]
Type=simple
ExecStartPre=-/usr/sbin/lgp update
ExecStart=/usr/sbin/lgp daemon
Restart=on-failure
RestartSec=60
TimeoutStartSec=30min

[Install]
WantedBy=multi-user.target
";

/// Computer startup and shutdown scripts from GPOs.
pub const SCRIPTS_SERVICE: &str = "\
[Unit]
Description=Linux Group Policy startup and shutdown scripts
Wants=network-online.target
After=network-online.target lgp.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/lgp scripts startup
ExecStop=/usr/sbin/lgp scripts shutdown
TimeoutStartSec=15min
TimeoutStopSec=15min

[Install]
WantedBy=multi-user.target
";

/// pam_exec hook for user policy and logon/logoff scripts. Optional: a
/// failure never blocks a login.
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
