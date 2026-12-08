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

pub const DEBIAN_PAM_PROFILE: &str = "\
Name: Linux Group Policy (user policy, logon and logoff scripts)
Default: yes
Priority: 0
Session-Type: Additional
Session:
\toptional\t\t\tpam_exec.so quiet /usr/sbin/lgp pam
";
