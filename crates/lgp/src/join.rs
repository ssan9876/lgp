//! `lgp join` and `lgp leave`: an all-in-one domain join built on adcli
//! (computer account + keytab) and SSSD (identities, logins, Kerberos), the
//! same components realmd uses, plus lgp's own service and PAM hook.

use crate::ad::discover;
use crate::config::{Config, CACHE_DIR, INSTALLED_BINARY};
use crate::cse::environment::{self, PAM_ENV_FILE};
use crate::cse::{CseResult, CseStatus, UserInfo};
use crate::distro::{Distro, Family};
use crate::engine::Engine;
use crate::exit::Steps;
use crate::hosts::{self, HOSTS};
use crate::pam_setup::{self, Before};
use crate::sssd_config;
use crate::state::{self, DesiredFile, State};
use crate::state_paths::{self, MACHINE_CCACHE, PENDING_BEFORE, STATE_FILE, WATCH_CCACHE};
use crate::sys::{systemctl, Cmd, CmdOut, Sys};
use crate::units;
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{BufRead, Write};

const OWNER: &str = "join";
/// Join adds `sss` here, unless authselect does.
const NSSWITCH: &str = "/etc/nsswitch.conf";

/// The format of [`PENDING_BEFORE`] this lgp writes (the alphas wrote none: format 0).
pub(crate) const PENDING_BEFORE_FORMAT: u32 = 2;
/// The fields format 2 added to [`PENDING_BEFORE`]: format 1 has no measurement
/// of them from before the package install.
const MEASURED_SINCE_FORMAT_2: [&str; 2] = ["sssd_was_enabled", "keytab_existed"];

/// Brings a [`PENDING_BEFORE`] value of format `from` to `from + 1`.
fn migrate_pending_before(from: u32, mut value: serde_json::Value) -> Result<serde_json::Value> {
    match from {
        // The alphas' file: format 1 holds the same fields.
        0 => Ok(value),
        // Format 1 measured PAM and NSS only: SSSD and the keytab are null here,
        // and [`before_first_attempt`] fills them from the system now, after the
        // older lgp's install, as that lgp measured them: no worse than it. An
        // earlier attempt's join record still wins ([`record_before_join`]).
        1 => {
            if let Some(fields) = value.as_object_mut() {
                for f in MEASURED_SINCE_FORMAT_2 {
                    fields.insert(f.into(), serde_json::Value::Null);
                }
            }
            Ok(value)
        }
        _ => bail!("no migration from {PENDING_BEFORE} format {from}"),
    }
}

/// What leave puts back as it was before the first join attempt installed
/// anything ([`PENDING_BEFORE`]).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BeforeJoin {
    #[serde(flatten)]
    pam_nss: Before,
    /// Measured before join's own package install: on Debian and Ubuntu
    /// sssd-common's postinst enables sssd.service when it is first installed.
    /// False without an SSSD configuration ([`sssd_set_up`]), enabled or not.
    sssd_was_enabled: bool,
    keytab_existed: bool,
    /// The packages join relies on that were installed as another package's
    /// dependencies ([`package_marks::dependencies`]): `apt-get install` marks
    /// them as the user's, so a retry could not tell. Not written while empty,
    /// so a record without it reads as before (an earlier lgp reads past it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dependencies: Vec<String>,
}

fn sssd_enabled(sys: &Sys) -> Result<bool> {
    Ok(sys.query(systemctl(["is-enabled", "--quiet", "sssd"]))?.ok())
}

/// Whether the computer had SSSD set up for its own use: a file SSSD reads its
/// configuration from ([`sssd_config::config_files`]: sssd.conf or a drop-in),
/// other than lgp's own drop-ins ([`sssd_config::configured`]). The SSSD
/// packages write none, but enable sssd.service (sssd-common's postinst on
/// Debian and Ubuntu, the preset on the RHEL family) and on some families add
/// `sss` to NSS and PAM when they are installed ([`sssd_packages_add`]), and
/// lgp's own .deb and .rpm install them before join runs: without a
/// configuration, those are the packages', not the computer's. Nor is an sssd.conf
/// that join wrote (#201): a failed attempt of an lgp that measured the computer
/// otherwise (a [`PENDING_BEFORE`] to migrate) left one. In the state (`st`) it is
/// join's file, and the computer had its own only when there is a backup of it; an
/// attempt that ended before it saved the state left only its first line to tell.
fn sssd_set_up(sys: &Sys, st: &State) -> Result<bool> {
    let mut files = sssd_config::config_files(sys);
    let joins = match st.files.get(sssd_config::SSSD_CONF).filter(|m| m.owner == OWNER) {
        Some(m) => m.backup.is_none() && m.link.is_none(),
        None => sys.read_opt(sssd_config::SSSD_CONF)?.is_some_and(|text| text.starts_with(SSSD_CONF_HEADER.as_bytes())),
    };
    if joins {
        files.retain(|f| f != std::path::Path::new(sssd_config::SSSD_CONF));
    }
    Ok(sssd_config::configured(&files))
}

#[derive(clap::Args, Debug)]
pub struct JoinArgs {
    /// DNS name of the Active Directory domain, e.g. corp.example.com
    pub domain: String,
    /// Domain account allowed to join computers: user, DOMAIN\user or user@domain
    #[arg(short = 'U', long = "user", default_value = "Administrator")]
    pub user: String,
    /// OU for the computer account, e.g. "OU=Linux,DC=corp,DC=example,DC=com"
    #[arg(long)]
    pub ou: Option<String>,
    /// Computer account name (default: the host name, upper case, 15 characters max)
    #[arg(long)]
    pub computer_name: Option<String>,
    /// Join through this domain controller instead of discovering one (the join and its first refresh: later refreshes discover one)
    #[arg(long)]
    pub dc: Option<String>,
    /// Read the password from standard input (for automation)
    #[arg(long)]
    pub password_stdin: bool,
    /// Do not install required packages
    #[arg(long)]
    pub no_install: bool,
    /// Users log in as user@domain instead of user
    #[arg(long)]
    pub fully_qualified_names: bool,
}

#[derive(clap::Args, Debug)]
pub struct LeaveArgs {
    /// Also delete the computer account, authenticating as this domain account
    #[arg(short = 'U', long = "user")]
    pub user: Option<String>,
    /// Read the password from standard input
    #[arg(long)]
    pub password_stdin: bool,
    /// Keep the settings GPOs applied instead of reverting them
    #[arg(long)]
    pub keep_policy: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct JoinState {
    /// How the PAM hook was installed: "debian", "authselect:<previous profile>"
    /// (empty when not known: none was selected, or only lgp's own), "suse",
    /// "arch", or "manual".
    pam: String,
    /// The PAM files lgp added its lines to ([`pam_setup::edit_stack`]: SUSE, Arch).
    pam_files: Vec<pam_setup::Edited>,
    sssd_was_enabled: bool,
    keytab_existed: bool,
    /// PAM and NSS before join installed packages; None for joins by 0.1.0-alpha.1.
    before: Option<Before>,
    /// The line of /etc/hosts join put the FQDN first on, for leave to put back.
    hosts: Option<hosts::HostsEdit>,
    /// The computer account `adcli join` made, saved right after it succeeded,
    /// before join's next stop point: a failed join's leave names it (#198).
    /// None before that, and in the records of an earlier lgp (which reads
    /// past it); not written while None, so such a record reads as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<JoinedAccount>,
    /// The computer account `adcli join` was asked to make, saved before it ran and
    /// removed once it answered: join could not save what it answered (#207), was
    /// killed, or adcli gave no answer within its time limit, so the account may
    /// be in the domain. Not written while None, as `account`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asked: Option<JoinedAccount>,
    /// The packages join marked as installed by the user, for leave to mark as
    /// dependencies again ([`package_marks`]). None in the records of an earlier
    /// lgp, which marked none: [`refresh_join_files`] does it then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    marked: Option<Vec<String>>,
}

/// The computer account a join made ([`JoinState::account`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JoinedAccount {
    /// The account's name without its `$`.
    computer: String,
    realm: String,
}

/// A line of join's or leave's progress on `out`. A write that fails (the reader
/// of a pipe went away: `lgp join ... | head`, `ssh host sudo lgp join ...` without
/// a terminal) is dropped: output never stops a join or leave part way, where
/// `println!` panicked (exit 101). Nor does the SIGHUP of an interactive session
/// that dropped, from the first change on ([`Steps`]): join and leave run to
/// the end, and what they print then is dropped here.
macro_rules! say {
    ($out:expr, $($arg:tt)*) => {
        let _ = writeln!($out, $($arg)*);
    };
}

/// Takes the join lock ([`crate::engine::JOIN_LOCK`]) for a join or leave,
/// saying on `out` that it waits when another join or leave holds it.
fn join_lock(sys: &Sys, out: &mut dyn Write) -> Result<crate::engine::JoinLock> {
    crate::engine::join_lock(sys, &mut || {
        say!(out, "Waiting for another `lgp join` or `lgp leave` to finish ({})", crate::engine::JOIN_LOCK);
    })
}

fn step(out: &mut dyn Write, msg: &str) {
    say!(out, "==> {msg}");
}

/// What a join stopped by Ctrl-C or SIGTERM ([`Steps::check`]) before its
/// record leaves (as [`crate::exit::ENDED_WAITING`] says).
const JOIN_NOT_YET: &str = "join changed nothing but the packages it installed and join-before.json \
                            (how the computer was before them, which the next join reuses); run `lgp join` again to join";
/// What a join stopped after its record was saved, before `adcli join`, leaves:
/// leave undoes it from the record.
const JOIN_PART_WAY: &str = "this computer is part way joined: `lgp leave` puts it back";
/// What a join stopped just before its first refresh leaves.
const JOINED_REFRESH_IN_BACKGROUND: &str = "this computer is joined; lgp.service runs the first refresh in the background \
                                            (`systemctl status lgp.service` shows it, `lgp result` once done)";

/// What a join stopped after `adcli join` made the computer account `computer`
/// (without its `$`) in `domain` leaves. Before lgp.toml is written
/// (`configured` false), `lgp leave` takes the failed-join path, which cannot
/// delete the account: the line says how to delete it by hand. After it, `lgp
/// leave -U` deletes it.
fn join_part_way_with_account(domain: &str, computer: &str, configured: bool) -> String {
    if configured {
        format!(
            "this computer is part way joined, and its computer account {computer}$ is in {domain}: \
             `lgp leave -U <user>` puts this computer back and deletes the account (`lgp leave` keeps it)"
        )
    } else {
        format!(
            "this computer is part way joined, and its computer account {computer}$ is in {domain}: \
             `lgp leave` puts this computer back but cannot delete the account; delete it by hand: {}",
            delete_by_hand(domain, computer)
        )
    }
}

/// The command that finishes a leave stopped at its stop point: `lgp leave`
/// with the options that change what it does (`-U`, `--keep-policy`,
/// `--password-stdin`), as `args` has them. The stop comes before leave
/// deletes the computer account or removes lgp.toml, so the same command run
/// again does all that the first was asked to.
fn leave_command(args: &LeaveArgs) -> String {
    let mut cmd = String::from("lgp leave");
    if let Some(user) = &args.user {
        // A name that starts with `-` would be read as an option after `-U `
        // (clap refuses `-U -x`); joined to `--user=` it is the value.
        let flag = if user.starts_with('-') { " --user=" } else { " -U " };
        cmd.push_str(flag);
        cmd.push_str(&shell_word(user));
    }
    if args.keep_policy {
        cmd.push_str(" --keep-policy");
    }
    if args.password_stdin {
        cmd.push_str(" --password-stdin");
    }
    cmd
}

/// `word` as a shell reads it back: as it is when the shell would not change
/// it, else in single quotes (`DOMAIN\user`, a name with a space).
fn shell_word(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./_-".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        crate::sys::sh_quote(word)
    }
}

/// What a leave stopped before it took SSSD and lgp out of PAM leaves, and the
/// command ([`leave_command`]) that finishes it.
fn leave_part_way(args: &LeaveArgs) -> String {
    let policy = if args.keep_policy { "kept" } else { "reverted" };
    format!("this computer is still joined, with lgp.service stopped and its Group Policy {policy}: run `{}` again to finish", leave_command(args))
}

/// Join's next step: stops join here if a Ctrl-C or SIGTERM came during the
/// step before ([`Steps::check`]), saying `left`, else says the step.
fn join_step(steps: &Steps, out: &mut dyn Write, left: &str, msg: &str) -> Result<()> {
    steps.check(left)?;
    step(out, msg);
    Ok(())
}

pub fn required_packages(family: Family) -> Vec<&'static str> {
    match family {
        Family::Debian => vec!["adcli", "sssd", "sssd-ad", "sssd-tools", "libnss-sss", "libpam-sss", "krb5-user", "ldap-utils", "smbclient", "cifs-utils"],
        Family::RedHat => vec![
            "adcli",
            "sssd",
            "sssd-ad",
            "sssd-tools",
            "krb5-workstation",
            "openldap-clients",
            "samba-client",
            "oddjob",
            "oddjob-mkhomedir",
            "authselect",
            "cifs-utils",
        ],
        // pam-config: how join puts SSSD in PAM (Tumbleweed and Leap 16 may come without it).
        Family::Suse => vec!["adcli", "sssd", "sssd-ad", "sssd-tools", "krb5-client", "openldap2-client", "samba-client", "cifs-utils", "pam-config"],
        Family::Arch => vec!["adcli", "sssd", "krb5", "openldap", "smbclient", "cifs-utils"],
        Family::Unknown => vec![],
    }
}

/// Where Arch Linux users get adcli, which is not in Arch's repositories.
pub const ARCH_ADCLI: &str = "https://aur.archlinux.org/packages/adcli";

/// The packages join installs: [`required_packages`], on Arch without those
/// already installed. Arch has adcli only in the AUR, and `pacman -S` refuses it
/// ("target not found") whether it is installed or not: an adcli from the AUR (or
/// built by hand) is left out, and without one join stops and says where to get it.
fn packages_to_install(sys: &Sys, distro: &Distro) -> Result<Vec<String>> {
    let pkgs: Vec<String> = required_packages(distro.family).into_iter().map(str::to_owned).collect();
    if distro.family != Family::Arch {
        return Ok(pkgs);
    }
    let mut missing = Vec::new();
    for p in pkgs {
        if !distro.package_installed(sys, &p)? {
            missing.push(p);
        }
    }
    if missing.iter().any(|p| p == "adcli") {
        if !sys.have("adcli") {
            bail!("adcli is not in Arch Linux's repositories: install it from the AUR ({ARCH_ADCLI}), then run `lgp join` again");
        }
        missing.retain(|p| p != "adcli");
    }
    Ok(missing)
}

/// Fails when a program join runs is missing (not in a dry run, which installs nothing).
fn programs_present(sys: &Sys) -> Result<()> {
    let missing: Vec<&str> = ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"].into_iter().filter(|p| !sys.have(p)).collect();
    if !missing.is_empty() && !sys.dry_run {
        bail!("required programs are missing: {}", missing.join(", "));
    }
    Ok(())
}

/// Installed by join on Debian but not a .deb dependency (AC4): krb5-user pulls
/// krb5-config, whose debconf question about the default realm would stop
/// `apt install ./lgp*.deb` for input. Join installs it non-interactively.
#[cfg(test)]
pub const DEB_JOIN_ONLY: &[&str] = &["krb5-user"];

/// NetBIOS-style computer name: upper case, at most 15 characters.
pub fn default_computer_name(hostname: &str) -> String {
    let short = hostname.split('.').next().unwrap_or(hostname);
    short.to_ascii_uppercase().chars().take(15).collect()
}

pub fn krb5_conf(domain: &str, realm: &str, includedir: bool) -> String {
    let inc = if includedir { "includedir /etc/krb5.conf.d/\n\n" } else { "" };
    format!(
        "# Written by `lgp join`; restored to the previous version by `lgp leave`.\n{inc}\
         [libdefaults]\n    default_realm = {realm}\n    dns_lookup_realm = false\n    dns_lookup_kdc = true\n    rdns = false\n\
         \x20   ticket_lifetime = 24h\n    renew_lifetime = 7d\n    forwardable = true\n    udp_preference_limit = 0\n\n\
         [domain_realm]\n    .{domain} = {realm}\n    {domain} = {realm}\n"
    )
}

/// The first words of the sssd.conf join writes, by which [`sssd_set_up`] knows it
/// (every release's join wrote them).
const SSSD_CONF_HEADER: &str = "# Written by `lgp join`.";

pub fn sssd_conf(domain: &str, realm: &str, fqdn: &str, fully_qualified: bool) -> String {
    let (fq, home) = if fully_qualified { ("True", "/home/%u@%d") } else { ("False", "/home/%u") };
    format!(
        "{SSSD_CONF_HEADER} Put local additions in /etc/sssd/conf.d/.\n\
         [sssd]\ndomains = {domain}\nservices = nss, pam\n\n\
         [domain/{domain}]\nid_provider = ad\naccess_provider = ad\nad_domain = {domain}\nkrb5_realm = {realm}\nad_hostname = {fqdn}\n\
         cache_credentials = True\nkrb5_store_password_if_offline = True\nldap_id_mapping = True\n\
         use_fully_qualified_names = {fq}\nfallback_homedir = {home}\ndefault_shell = /bin/bash\n\
         # Enforce Windows logon rights from GPOs (Allow/Deny log on locally, through Remote Desktop Services, ...).\n\
         ad_gpo_access_control = enforcing\n"
    )
}

/// The `network_timeout_secs` join writes to lgp.toml, and uses itself.
const NETWORK_TIMEOUT_SECS: u64 = 20;

/// How long join waits for `systemctl start lgp.service`, which runs the
/// first refresh (the unit's `TimeoutStartSec=30min`). Every other systemctl
/// call has [`crate::sys::SYSTEMCTL_SECS`], or [`SCRIPTS_STOP_SECS`].
const FIRST_REFRESH_SECS: u64 = 1800;

/// How long leave waits for `systemctl disable --now` of lgp.service and
/// lgp-scripts.service, whose stop runs the computer's shutdown scripts: the
/// unit's `TimeoutStopSec` (15 min) for them, then as long again for them to
/// end after systemd's SIGTERM, and 5 minutes more. Leave removes the scripts
/// folder only once that call has returned within this limit, never while the
/// stop may still run them.
const SCRIPTS_STOP_SECS: u64 = 2 * 15 * 60 + 5 * 60;

/// How long `lgp leave -U` gives to deleting the computer account, the
/// preferred domain controller's `adcli info` included.
const DELETE_SECS: u64 = 120;

/// Whether a delete the preferred domain controller failed, with `code`
/// (adcli's exit code), is asked again of the one adcli finds: only when that
/// domain controller was the trouble, never after a credential or permission
/// error (it fails the same anywhere, and another attempt with a wrong
/// password counts toward the account's lockout), nor after a code lgp does
/// not know. The code, not the message: AD sends its own text (`0000202B:
/// RefErr: ...`, `SvcErr: ... 5001 (BUSY)`), which adcli prints as it is.
///
/// `adcli delete-computer` exits with `-res` (computer.c,
/// adcli_tool_computer_delete, 1033-1050; line numbers of adcli's upstream
/// source as read for issue #69), which comes to:
/// - 4, ADCLI_ERR_DIRECTORY, retried: no LDAP connection or rootDSE read at
///   the domain controller (adconn.c connect_and_lookup_naming, 984-1012),
///   before any password is sent; and any LDAP error of the account's lookup
///   or delete but insufficient access (adenroll.c 1367-1373, 1280-1287: a
///   referral, a busy or unavailable server), after the login succeeded. No
///   credential failure returns it.
/// - 5, ADCLI_ERR_CONFIG, retried: no usable domain controller (adconn.c
///   1145-1147), before any password; no such account (adenroll.c 3244-3248),
///   after the login.
/// - 124, lgp's own timeout ([`crate::sys`]), retried.
/// - 6, ADCLI_ERR_CREDENTIALS, never: no password (adconn.c 330-332), the
///   SASL bind refused (adconn.c 1202-1204, AD's `data 52e` included),
///   insufficient access to delete (adenroll.c 1275-1278).
/// - 3, ADCLI_ERR_FAIL, never: every failed kinit (adconn.c 791-792 replace
///   the 6 or 4 of handle_kinit_krb5_code, 352-389), a wrong, expired or
///   revoked password as much as a KDC it cannot reach or clock skew.
/// - 2, ADCLI_ERR_UNEXPECTED, and anything else: never.
fn delete_elsewhere(code: i32) -> bool {
    matches!(code, 4 | 5 | 124)
}

/// Whether adcli did not delete the account because there is none (#151): what
/// `lgp leave -U` asked for holds, so it is no failure. The exit code is also that
/// of a domain controller not found, so adcli's own message tells (adenroll.c 3245,
/// "No computer account for LGP-UBU24$ exists"; adcli translates none).
fn no_such_account(deleted: &CmdOut) -> bool {
    deleted.code == 5 && deleted.error_text().contains("No computer account for ")
}

/// The account name for adcli. Windows admins type `DOMAIN\user`, which adcli
/// would look up as a user named `DOMAIN\user`; `user@domain` and `user` pass
/// through unchanged.
pub fn login_name(user: &str) -> &str {
    user.rsplit_once('\\').map_or(user, |(_, u)| u)
}

/// What installing the SSSD packages adds to NSS and PAM on one family.
struct PackageSss {
    /// The nsswitch.conf databases the install puts `sss` on.
    nsswitch: &'static [&'static str],
    /// The PAM profiles ([`pam_setup::Before::pam_profiles`]) the install turns on.
    pam_profiles: &'static [&'static str],
}

/// What installing the SSSD packages lgp's .deb or .rpm depends on adds to NSS
/// and PAM, by family, measured in containers (issue #168): the install's
/// nsswitch.conf and PAM files diffed against the image's.
/// - Debian: libnss-sss's install puts `sss` on six databases and libpam-sss's
///   turns on pam-auth-update's `sss` profile. Ubuntu 26.04 (libnss-sss and
///   libpam-sss 2.12.0-1ubuntu5.8), Debian 13 (2.10.1-2+deb13u1).
///   Not `sudoers`: libsss-sudo, whose postinst adds `sudoers: files sss`, is
///   only a Suggests of sssd-common (2.12.0-1ubuntu5.8, 2.10.1-2+deb13u1), so
///   apt's default Install-Recommends leaves it out; measured on ubuntu:26.04
///   (26.04.1) and debian:13 with and without sudo installed first, the
///   install's only nsswitch.conf changes are the six databases above.
/// - RedHat: nothing. glibc's own nsswitch.conf already lists `sss` (passwd,
///   group, services, netgroup, automount; Rocky 8 shadow too) and the install
///   leaves the databases as they were. Rocky 9.9 (sssd 2.9.9-3.el9, glibc
///   2.34-290.el9_9) and Rocky 8.10 (sssd 2.9.4-5.el8_10.7, glibc
///   2.28-251.el8_10.2), each without authselect and with its `sssd` profile.
///   Rocky 10.3 (sssd 2.13.1-3.el10_3.1, authselect 1.5.3-1.el10, with sudo):
///   nsswitch.conf is authselect's `local` profile and stays so, byte for
///   byte, no `sss` and no `sudoers` line, though libsss_sudo is installed.
/// - Suse: nothing. openSUSE Leap 16.0 (sssd 2.10.2-160000.7.1), Tumbleweed
///   20261214 (sssd 2.13.2-2.1).
/// - Arch: nothing (join installs sssd itself, after measuring). Arch Linux
///   20261213 (sssd 2.13.2-1).
/// - Unknown: nothing measured, so nothing is taken for the packages'.
fn sssd_packages_add(family: Family) -> PackageSss {
    match family {
        Family::Debian => PackageSss { nsswitch: &["passwd", "group", "shadow", "services", "netgroup", "automount"], pam_profiles: &["sss"] },
        Family::RedHat | Family::Suse | Family::Arch | Family::Unknown => PackageSss { nsswitch: &[], pam_profiles: &[] },
    }
}

/// PAM, NSS, SSSD and the keytab before join installed anything. The SSSD
/// packages enable SSSD when they are installed (sssd-common's postinst on
/// Debian and Ubuntu, the preset on the RHEL family) and on some families turn
/// on `sss` in PAM and NSS ([`sssd_packages_add`]); without an SSSD
/// configuration ([`sssd_set_up`]: lgp's .deb or .rpm installed them first)
/// those are recorded as not the computer's own. A join that failed after installing them (wrong
/// password, unreachable DC) leaves those changes; the next attempt must not
/// record them as the computer's own, or leave would keep them. The first
/// attempt's record is kept until a join succeeds. A record that does not read
/// (a newer lgp's format, a damaged file) stops the join rather than be
/// measured again from what the failed attempt left. Join reads it in two
/// parts, [`earlier_attempt`] before the password prompt and
/// [`record_first_attempt`] after.
#[cfg(test)]
fn before_first_attempt(sys: &Sys, family: Family) -> Result<BeforeJoin> {
    record_first_attempt(sys, family, earlier_attempt(sys, family)?)
}

/// An earlier attempt's [`PENDING_BEFORE`], read and checked, and whether it
/// is of an older format, to be written again at this one; None when there is
/// none. Changes nothing, so join reads it before the password prompt (#184):
/// one that does not read is refused there. An older format's record is judged
/// as a new one is: without an SSSD configuration, SSSD and what the SSSD
/// packages add to NSS and PAM on `family` are the packages' (#168, #183).
fn earlier_attempt(sys: &Sys, family: Family) -> Result<Option<(BeforeJoin, bool)>> {
    let Some(b) = sys.read_opt(PENDING_BEFORE)? else { return Ok(None) };
    let mut value = state::read_versioned(PENDING_BEFORE, &b, PENDING_BEFORE_FORMAT, migrate_pending_before)?;
    // By the file's own format, never by a null: a null in a format-2 file is damage, refused below.
    let migrated = written_format(&b) < 2;
    let set_up = migrated && sssd_set_up(sys, &State::load(sys)?)?;
    if migrated {
        let sssd_was_enabled = set_up && sssd_enabled(sys)?;
        for (field, now) in MEASURED_SINCE_FORMAT_2.into_iter().zip([sssd_was_enabled, sys.exists("/etc/krb5.keytab")]) {
            value[field] = now.into();
        }
    }
    let mut before: BeforeJoin = serde_json::from_value(value).with_context(|| {
        format!("corrupt {PENDING_BEFORE}: remove it to record PAM, NSS, SSSD and the keytab as they are now, if no join attempt changed them")
    })?;
    if migrated && !set_up {
        drop_packages_sss(&mut before.pam_nss, family);
    }
    Ok(Some((before, migrated)))
}

/// Takes out of `pam_nss` the `sss` entries and PAM profile that installing the
/// SSSD packages adds on `family` ([`sssd_packages_add`]): without an SSSD
/// configuration they are the packages', not the computer's, and leave removes
/// them. Every other `sss` entry stays the computer's own. A new record and a
/// migrated one both go through here.
fn drop_packages_sss(pam_nss: &mut Before, family: Family) {
    let added = sssd_packages_add(family);
    pam_nss.nsswitch_sss.retain(|db| !added.nsswitch.contains(&db.as_str()));
    pam_nss.pam_profiles.retain(|p| !added.pam_profiles.contains(&p.as_str()));
}

/// Join's first change, the record `before_first_attempt` describes: `earlier`
/// ([`earlier_attempt`]) when there is one, else measured now and written. What
/// an earlier join's record says wins over what is measured now, with that
/// join's changes in place: `lgp join` run again on a joined computer whose
/// lgp.toml is gone (leave's refusal says to, [`leave_failed_join`]) would
/// otherwise take the SSSD and mkhomedir that join put in PAM for the
/// computer's own, and leave would keep them (#149).
fn record_first_attempt(sys: &Sys, family: Family, earlier: Option<(BeforeJoin, bool)>) -> Result<BeforeJoin> {
    if let Some((before, migrated)) = earlier {
        // Kept at format 2, so that a later attempt does not measure them again.
        if migrated && !sys.dry_run {
            sys.write_file(PENDING_BEFORE, &state::versioned_json(PENDING_BEFORE_FORMAT, &before)?, 0o600)?;
        }
        return Ok(before);
    }
    let mut pam_nss = pam_setup::record_before(sys, family)?;
    let st = State::load(sys)?;
    let set_up = sssd_set_up(sys, &st)?;
    if !set_up {
        drop_packages_sss(&mut pam_nss, family);
    }
    // A package manager that cannot tell does not stop a join.
    let dependencies = package_marks::dependencies(sys, family).unwrap_or_else(|e| {
        log::warn!("cannot tell which packages are installed as dependencies, so join marks none of them as installed by you: {e:#}");
        Vec::new()
    });
    let mut before = BeforeJoin { pam_nss, sssd_was_enabled: set_up && sssd_enabled(sys)?, keytab_existed: sys.exists("/etc/krb5.keytab"), dependencies };
    if st.cse.contains_key(OWNER) {
        let joined: JoinState = st.cse_get(OWNER)?;
        before.sssd_was_enabled = joined.sssd_was_enabled;
        before.keytab_existed = joined.keytab_existed;
        if let Some(pam_nss) = joined.before {
            before.pam_nss = pam_nss;
        }
    }
    if !sys.dry_run {
        sys.write_file(PENDING_BEFORE, &state::versioned_json(PENDING_BEFORE_FORMAT, &before)?, 0o600)?;
    }
    Ok(before)
}

/// The format a [`PENDING_BEFORE`] that [`state::read_versioned`] has read was
/// written at (0: none).
fn written_format(bytes: &[u8]) -> u64 {
    serde_json::from_slice::<serde_json::Value>(bytes).ok().and_then(|v| v.get("format").and_then(serde_json::Value::as_u64)).unwrap_or(0)
}

/// Join's record, read before join or leave changes anything: a state of a newer
/// lgp's format, or a record of join's that does not read, stops them there and
/// leaves the file as it is.
fn readable_record(sys: &Sys) -> Result<JoinState> {
    State::load(sys)?.cse_get(OWNER)
}

/// Saves join's record: what leave needs to undo it (`js`, and in `st` the files
/// join manages with their backups). Join saves it with each edit of a system
/// file (before the write, where join makes the edit itself or runs adcli),
/// not only at the end: a join that fails after such an edit leaves the file
/// edited, and the next attempt would take the edited file for the computer's
/// own, which leave would then keep.
fn save_record(sys: &Sys, st: &mut State, js: &JoinState) -> Result<()> {
    st.cse_set(OWNER, js);
    st.save(sys)
}

/// The keytab, SSSD, /etc/hosts line and authselect profile as they were before
/// the first attempt, the PAM files it added lgp's lines to, and the computer
/// account an attempt made (still in the domain, for leave to name). A failed attempt
/// (or the package install) may have changed them all; measured again, leave
/// would keep the computer account's key, SSSD and lgp's PAM lines as the
/// computer's own, and select a local authselect profile instead of the
/// computer's (`pam`, which [`pam_setup::configure`] keeps). Only
/// a failed attempt leaves join's record without lgp.toml, so its values win:
/// its keytab and SSSD came from the first attempt's `before` (or, written by an
/// older lgp, were measured before its adcli ran), and they hold also when
/// [`PENDING_BEFORE`] was removed since (its "corrupt" error says to). Without
/// one, the keytab and SSSD come from `before`, measured before any package install.
fn record_before_join(st: &State, before: BeforeJoin) -> Result<JoinState> {
    if st.cse.contains_key(OWNER) {
        let earlier: JoinState = st.cse_get(OWNER)?;
        return Ok(JoinState {
            keytab_existed: earlier.keytab_existed,
            sssd_was_enabled: earlier.sssd_was_enabled,
            before: Some(before.pam_nss),
            hosts: earlier.hosts,
            pam: earlier.pam,
            pam_files: earlier.pam_files,
            // The failed attempt's account is still in the domain.
            account: earlier.account,
            asked: earlier.asked,
            marked: earlier.marked,
        });
    }
    Ok(JoinState { keytab_existed: before.keytab_existed, sssd_was_enabled: before.sssd_was_enabled, before: Some(before.pam_nss), ..Default::default() })
}

/// Tests: what reading the password does instead, on this thread (a prompt
/// that blocks until the test lets it go).
#[cfg(test)]
type PasswordRead = Box<dyn Fn() -> Result<String>>;
#[cfg(test)]
thread_local! {
    static READ_PASSWORD: std::cell::RefCell<Option<PasswordRead>> = const { std::cell::RefCell::new(None) };
    /// Tests: run once join has written lgp.toml, on this thread. No command
    /// runs from there to join's next stop, so a test sends its signal here.
    static LGP_TOML_WRITTEN: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

fn read_password(prompt: &str, from_stdin: bool) -> Result<String> {
    #[cfg(test)]
    if let Some(read) = READ_PASSWORD.with(|r| r.borrow().as_ref().map(|read| read())) {
        return read;
    }
    if from_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        rpassword::prompt_password(prompt).context("cannot read the password")
    }
}

/// Joins this computer to `args.domain`, printing its progress on `out`.
/// `args.dc` serves the join and its first refresh only ([`crate::ad::join_dc`]);
/// it is never written to lgp.toml. Under the join lock for its whole run, from
/// before it judges whether the computer is joined or a failed attempt's record
/// is there: a leave or another join run meanwhile waits for it (#142); only join
/// and leave create or remove lgp.toml and join's record. Under the refresh lock
/// as well from when it loads the state to change it (after the password prompt
/// and the package install, so a logon is not held up by them) until lgp.toml is
/// written and [`PENDING_BEFORE`] removed. Before that it changes nothing a
/// refresh reads or writes: it reads files written whole (lgp.toml, the state)
/// and writes only [`PENDING_BEFORE`], which refreshes never read. Nothing under
/// the refresh lock takes it again (flock is per open file: that would wait
/// forever); it is released before lgp.service starts, whose first refresh
/// (`lgp update`) takes it. It reads the password before its first change, so
/// that no step after that needs the terminal (#185). From its first change to
/// its end it holds [`Steps`], let go only around the wait for the refresh
/// lock: a SIGHUP does not stop it, and Ctrl-C or SIGTERM stop it only
/// between two steps up to just before the first refresh, with an error
/// ([`crate::exit::Stopped`]) that says what is left.
pub fn join(sys: &Sys, args: &JoinArgs, out: &mut dyn Write) -> Result<()> {
    let _joining = join_lock(sys, out)?;
    if let Some(cfg) = Config::load(sys)? {
        bail!("this computer is already joined to {} as {}; run `lgp leave` first", cfg.domain, cfg.computer_account);
    }
    readable_record(sys)?;
    let distro = Distro::detect(sys);
    let domain = args.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    // Before anything else: adcli would refuse it only after the password prompt
    // and the package install (#204).
    if domain.is_empty() {
        bail!("the domain name is empty: run `lgp join <domain>` with its DNS name, such as corp.example.com");
    }
    let realm = domain.to_ascii_uppercase();
    say!(out, "Joining {} ({}) to {domain}", distro.pretty_name, std::env::consts::ARCH);
    // The refusals that need no network and read nothing the install changes
    // come before the password prompt (#184): the computer name, an earlier
    // attempt's join-before.json, which packages to install (Arch's adcli),
    // and with --no-install the programs join runs.
    let hostname = sys.read_string_opt("/proc/sys/kernel/hostname")?.unwrap_or_default().trim().to_owned();
    let computer = args.computer_name.clone().map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| default_computer_name(&hostname));
    if computer.is_empty() || computer.len() > 15 {
        bail!("computer name {computer:?} must be 1-15 characters (use --computer-name)");
    }
    let short = hostname.split('.').next().unwrap_or(&hostname).to_ascii_lowercase();
    let fqdn = if hostname.contains('.') { hostname.to_ascii_lowercase() } else { format!("{short}.{domain}") };
    let earlier = earlier_attempt(sys, distro.family)?;
    let pkgs = if args.no_install || required_packages(distro.family).is_empty() { Vec::new() } else { packages_to_install(sys, &distro)? };
    if args.no_install {
        programs_present(sys)?;
    }
    let user = login_name(&args.user);
    // Asked before the first change, while the admin is certainly there (#185):
    // a session that drops during the long package install would leave join at
    // a prompt with no terminal. So a wrong domain or a domain controller that
    // does not answer is said after the password is typed. A signal here ends
    // lgp at once, with nothing changed.
    let password = read_password(&format!("Password for {user}@{realm}: "), args.password_stdin)?;
    // From the first change (join-before.json, then the packages) to the end,
    // the first refresh included: no SIGHUP stops join, and Ctrl-C and SIGTERM
    // stop it only between two steps, up to just before the first refresh.
    // Let go only around the wait for the refresh lock.
    let steps = Steps::hold();
    let before = record_first_attempt(sys, distro.family, earlier)?;

    if !args.no_install {
        if required_packages(distro.family).is_empty() {
            say!(
                out,
                "    unknown distribution {:?}: install adcli, sssd (with the AD provider), MIT Kerberos clients, ldapsearch and smbclient yourself",
                distro.id
            );
        } else if !pkgs.is_empty() {
            step(out, &format!("Installing {}", pkgs.join(" ")));
            distro.install_packages(sys, &pkgs)?;
        }
        programs_present(sys)?;
    }
    // Before the refresh lock: a package manager at work can hold this up.
    // join-before.json says what was marked otherwise, until join's record does.
    let (marked, unmarked) = package_marks::keep(sys, distro.family, &before.dependencies);
    if let Some(w) = unmarked {
        say!(out, "    warning: {w}");
    }

    steps.check(JOIN_NOT_YET)?;
    step(out, "Finding a domain controller");
    let info = discover::adcli_info(sys, &domain, args.dc.as_deref(), NETWORK_TIMEOUT_SECS)?;
    let dc = args.dc.clone().unwrap_or(info.domain_controller.clone());
    say!(out, "    domain controller {dc}, site {}", info.computer_site.as_deref().unwrap_or("(none)"));
    // adcli connects to the domain controller it is named without a bound of
    // its own: one that answered `adcli info` and then stopped answering would
    // hold `adcli join` to its time limit. Checked before join's record is saved.
    if let Err(e) = discover::ldap_port_accepts(&dc, NETWORK_TIMEOUT_SECS) {
        bail!("cannot join through {dc}: {e:#}\nJoin through another domain controller with --dc <domain controller>.");
    }

    steps.check(JOIN_NOT_YET)?;
    // No step runs while a refresh holds the lock: a signal there ends lgp at
    // once, with nothing changed but the packages and join-before.json. The
    // guard is back before the next change (join's record). From here join
    // changes the state and the files a refresh reads.
    let lock = steps.let_go(|| crate::engine::lock(sys))?;
    let mut st = State::load(sys)?;
    let mut js = record_before_join(&st, before)?;
    // 0.1.0-alpha.8 recorded the SSSD its package install enabled as the computer's own (#201).
    js.sssd_was_enabled &= sssd_set_up(sys, &st)?;
    let kept = js.marked.get_or_insert_default();
    kept.extend(marked.into_iter().filter(|p| !kept.contains(p)).collect::<Vec<_>>());
    save_record(sys, &mut st, &js)?;

    join_step(&steps, out, JOIN_PART_WAY, &format!("Creating computer account {computer}$"))?;
    let account = JoinedAccount { computer: computer.clone(), realm: realm.clone() };
    let asked_before = js.asked.replace(account.clone());
    save_record(sys, &mut st, &js)?;
    // Through the domain controller `adcli info` found (or `--dc`), whose LDAP
    // port was checked above: LDAPNETWORK_TIMEOUT does not bound adcli's
    // connection to a named domain controller, so a domain controller that
    // accepts the connection and then answers nothing holds adcli to the
    // 180 seconds.
    let mut cmd = discover::adcli("join", NETWORK_TIMEOUT_SECS)
        .args([&format!("--domain={domain}"), &format!("--domain-realm={realm}"), &format!("--domain-controller={dc}")])
        .args([format!("--login-user={user}"), "--stdin-password".into(), format!("--computer-name={computer}"), format!("--host-fqdn={fqdn}")])
        .args([
            format!("--os-name={}", if distro.name.is_empty() { "Linux".into() } else { distro.name.clone() }),
            format!("--os-version={}", distro.version_id),
        ])
        .args(["--host-keytab=/etc/krb5.keytab"])
        .stdin(format!("{password}\n"))
        .timeout_secs(180);
    // adcli's standard input has its copy; the steps below need none.
    drop(password);
    if let Some(ou) = &args.ou {
        cmd = cmd.arg(format!("--domain-ou={ou}"));
    }
    let adcli = sys.exec(cmd);
    if !adcli.as_ref().is_ok_and(|a| a.ok() || a.timed_out()) {
        // Refused, or never started: most likely no account of this attempt's.
        js.asked = asked_before;
        if let Err(e) = save_record(sys, &mut st, &js) {
            say!(out, "    warning: {e:#}");
        }
    }
    let adcli = adcli?;
    if !adcli.ok() {
        bail!("adcli could not join the domain: {}", adcli.error_text());
    }
    // From here the computer account is in the domain: a stop names it, and
    // what deletes it. Recorded before the next stop point, so that the leave
    // of a join that stops or fails from here says the same (#198).
    js.account = Some(account);
    js.asked = None;
    let part_way = join_part_way_with_account(&domain, &computer, false);
    if let Err(e) = save_record(sys, &mut st, &js) {
        bail!("{e:#}\n{part_way}");
    }

    join_step(&steps, out, &part_way, "Configuring Kerberos, SSSD and lgp")?;
    let desired = join_files(
        sys,
        &st,
        &distro,
        &sssd_conf(&domain, &realm, &fqdn, args.fully_qualified_names),
        &krb5_conf(&domain, &realm, sys.exists("/etc/krb5.conf.d")),
    )?;
    let mut changes = Vec::new();
    state::sync_files(sys, &mut st, OWNER, &desired, &mut changes, None)?;
    // The backups are on disk now; without the record of them a later failure
    // makes the next attempt back up join's own files as the originals.
    save_record(sys, &mut st, &js)?;
    let earlier = js.hosts.clone();
    let written = resolve_to_fqdn(sys, &hostname, &fqdn, out, |edit| {
        js.hosts = Some(edit.clone());
        save_record(sys, &mut st, &js)
    });
    // Nothing written now: the line is as an earlier attempt edited it (its
    // record holds the computer's own line), or it needed no edit.
    js.hosts = written.or(earlier);

    steps.check(&part_way)?;
    install_binary(sys, &std::env::current_exe().context("cannot locate the lgp binary")?, out)?;

    // The pam_env line reads this file; without it pam_env logs an error at every session.
    if !sys.exists(PAM_ENV_FILE) {
        sys.write_file(PAM_ENV_FILE, environment::pam_env_placeholder().as_bytes(), 0o644)?;
    }
    steps.check(&part_way)?;
    // Recorded before authselect selects lgp's profile: a failed attempt's record
    // then holds the computer's profile for the retry.
    let recorded = js.pam.clone();
    let how = pam_setup::configure(sys, &distro, &recorded, &mut |how| {
        js.pam = how.to_owned();
        save_record(sys, &mut st, &js)
    })?;
    js.pam = how;
    // pam-auth-update and pam-config have run: a leave after a failure below
    // (the record without lgp.toml) takes SSSD and lgp out of PAM again.
    save_record(sys, &mut st, &js)?;
    steps.check(&part_way)?;
    sys.exec_ok(systemctl(["enable", "sssd"]))?;
    sys.exec_ok(systemctl(["restart", "sssd"]))?;

    steps.check(&part_way)?;
    Config {
        domain: domain.clone(),
        realm: realm.clone(),
        computer_account: format!("{computer}$"),
        keytab: "/etc/krb5.keytab".into(),
        // `--dc` is for the join (and its first refresh, below), as
        // `Add-Computer -Server` on Windows: in lgp.toml it would be every
        // refresh's first choice for good.
        domain_controller: None,
        site: None,
        sssd_domain: None,
        network_timeout_secs: NETWORK_TIMEOUT_SECS,
    }
    .save(sys)?;
    #[cfg(test)]
    LGP_TOML_WRITTEN.with(|h| h.borrow().as_ref().map(|h| h()));
    // lgp's own lines last, with lgp.toml written: a join that fails before here
    // leaves them out, and one that fails while writing them can be left (leave
    // needs lgp.toml), with the files recorded before the first write.
    let (how, recorded) = (js.pam.clone(), js.pam_files.clone());
    let stack = pam_setup::edit_stack(sys, &how, &recorded, &mut |files| {
        js.pam_files = files.to_vec();
        save_record(sys, &mut st, &js)
    })?;
    js.pam_files = stack.edited;
    for c in &stack.changes {
        say!(out, "    PAM: {c}");
    }
    for w in &stack.warnings {
        say!(out, "    warning: {w}");
    }
    save_record(sys, &mut st, &js)?;
    if !sys.dry_run {
        let _ = sys.remove_file(PENDING_BEFORE);
    }
    // Before lgp.service starts, whose ExecStartPre (`lgp update`) takes the
    // refresh lock. The join lock is held to the end: a leave waits for all of it.
    drop(lock);
    steps.check(&join_part_way_with_account(&domain, &computer, true))?;

    // The first refresh (another process, below) reads from the domain
    // controller the account was just created on: the others may not have it yet.
    let handed = match &args.dc {
        Some(dc) => crate::ad::join_dc::write(sys, &domain, dc, crate::ad::preferred::now()),
        None => sys.remove_file(crate::ad::join_dc::JOIN_DC),
    };
    if let Err(e) = handed {
        say!(out, "    warning: the first refresh will find a domain controller itself: {e:#}");
    }

    step(out, "Applying Group Policy");
    sys.exec_ok(systemctl(["daemon-reload"]))?;
    sys.exec_ok(systemctl(["enable", "lgp.service", "lgp-scripts.service"]))?;
    // The last stop. The computer is joined: stopped here, join leaves the first
    // refresh to lgp.service without waiting for it. Past here the refresh,
    // once started, runs to its end, and so does join.
    if let Err(stop) = steps.check(JOINED_REFRESH_IN_BACKGROUND) {
        // The stop and its line win over a failed start: the computer is joined
        // either way, and the warning says what to run.
        if let Err(e) = sys.exec_ok(systemctl(["start", "--no-block", "lgp.service"])) {
            say!(out, "    warning: lgp.service did not start ({e:#}): start it with `systemctl start lgp.service`");
        }
        return Err(stop.into());
    }
    steps.no_stop_ahead();
    // Starting the service runs the first refresh (ExecStartPre=lgp update).
    let started = sys.exec(systemctl(["start", "lgp.service"]).timeout_secs(FIRST_REFRESH_SECS))?;
    if !started.ok() {
        say!(out, "    lgp.service did not start: {}", started.error_text());
    }
    if let Ok(Some(r)) = crate::rsop::load(sys, "machine") {
        say!(out, "\n{}", crate::rsop::render(&r, false));
    }
    say!(out, "Joined {domain} as {computer}$.");
    say!(out, "Next: copy the Linux ADMX templates to the Central Store (see `lgp admx --help`) and link GPOs to this computer's OU.");
    if js.pam == "manual" {
        say!(
            out,
            "\nThis distribution needs manual PAM setup. Add pam_sss (auth, account, password, session), pam_mkhomedir \
             (session) and these lines to the session stack:\n    {}\n    {}",
            units::PAM_ENV_LINE,
            units::PAM_LINE
        );
    }
    Ok(())
}

/// Brings what join set up up to this version on a computer joined by an
/// earlier lgp, so an upgrade needs no leave and join: the daemon runs it at
/// start, and the packages restart the daemon after an upgrade. Returns what
/// changed; nothing when not joined or already current. The /etc/hosts line
/// ([`resolve_to_fqdn`]) is join's alone: name resolution changes when the
/// admin joins, not when a package upgrades. Under the refresh lock, as leave
/// and every refresh: join's record in the state is read, changed and saved.
///
/// The package marks ([`mark_an_older_joins_packages`]) come first, without the
/// lock: right after an upgrade they wait for the package manager to finish.
pub fn refresh_join_files(sys: &Sys) -> Result<Vec<String>> {
    let marked = mark_an_older_joins_packages(sys)?;
    let _lock = crate::engine::lock(sys)?;
    // After the lock: a leave that held it has removed lgp.toml.
    if Config::load(sys)?.is_none() {
        return Ok(Vec::new());
    }
    let mut changed = Vec::new();
    // pam_env logs an error at every session when its file is missing.
    if !sys.exists(PAM_ENV_FILE) {
        sys.write_file(PAM_ENV_FILE, environment::pam_env_placeholder().as_bytes(), 0o644)?;
        changed.push(format!("created {PAM_ENV_FILE}"));
    }
    let mut st = State::load(sys)?;
    let mut js: JoinState = st.cse_get(OWNER)?;
    if let Some(marked) = marked.filter(|_| js.marked.is_none()) {
        if !marked.is_empty() {
            changed.push(format!("marked {} as installed by you, so that removing lgp's package keeps them", marked.join(", ")));
        }
        js.marked = Some(marked);
        save_record(sys, &mut st, &js)?;
    }
    changed.extend(pam_setup::refresh(sys, &js.pam)?);
    let (how, recorded) = (js.pam.clone(), js.pam_files.clone());
    let stack = pam_setup::edit_stack(sys, &how, &recorded, &mut |files| {
        js.pam_files = files.to_vec();
        save_record(sys, &mut st, &js)
    })?;
    for w in &stack.warnings {
        log::warn!("PAM: {w}");
    }
    changed.extend(stack.changes);
    Ok(changed)
}

/// For a computer joined by an lgp that did not ([`JoinState::marked`] is None):
/// marks the packages the join relies on as installed by the user, once (a mark
/// the admin changes later stays). Returns those marked; None when there is
/// nothing to record: not joined, done already, or it failed (a warning), so
/// that the daemon's next start tries again.
fn mark_an_older_joins_packages(sys: &Sys) -> Result<Option<Vec<String>>> {
    if Config::load(sys)?.is_none() || readable_record(sys)?.marked.is_some() {
        return Ok(None);
    }
    let family = Distro::detect(sys).family;
    let (marked, failed) = match package_marks::dependencies(sys, family) {
        Ok(pkgs) => package_marks::keep(sys, family, &pkgs),
        Err(e) => (Vec::new(), Some(format!("cannot tell which packages are installed as dependencies: {e:#}"))),
    };
    if let Some(why) = &failed {
        log::warn!("{why}");
    }
    Ok(failed.is_none().then_some(marked))
}

/// Join's step for Kerberos ssh: a short `hostname` resolves to the joined
/// `fqdn` (see [`hosts`]); a host name that is an FQDN already needs nothing.
/// A failure is said and does not stop the join: the computer is joined, only
/// ssh with Kerberos would be refused. The line is written only once `record`
/// has kept the edit, so a join that fails afterwards still leaves leave the
/// line to put back; an edit that cannot be recorded is not made.
fn resolve_to_fqdn(
    sys: &Sys,
    hostname: &str,
    fqdn: &str,
    out: &mut dyn Write,
    record: impl FnOnce(&hosts::HostsEdit) -> Result<()>,
) -> Option<hosts::HostsEdit> {
    if hostname.is_empty() || hostname.contains('.') {
        return None;
    }
    let planned = sys.read_string_opt(HOSTS).map(|text| text.and_then(|h| hosts::with_fqdn_first(&h, hostname, fqdn)).map(|(_, edit)| edit));
    let written = planned.and_then(|edit| match edit {
        Some(edit) => {
            record(&edit)?;
            hosts::put_fqdn_first(sys, hostname, fqdn)
        }
        None => Ok(None),
    });
    match written {
        Ok(Some(edit)) => {
            say!(out, "    {HOSTS}: {hostname} now resolves to {fqdn} (for Kerberos ssh): `{}` was `{}`", edit.written, edit.original);
            Some(edit)
        }
        Ok(None) => None,
        Err(e) => {
            say!(out, "    warning: {HOSTS} not changed ({e:#}): ssh with Kerberos needs {hostname} to resolve to {fqdn}");
            None
        }
    }
}

/// True when the lgp .deb or .rpm is installed: it ships the units.
fn packaged(sys: &Sys) -> bool {
    units::UNITS.iter().all(|(name, _)| sys.exists(format!("{}/{name}", units::PACKAGE_UNIT_DIR)))
}

/// Puts the running binary where the units expect it (tarball installs). A
/// package install already has it there: nothing is copied, and a binary run
/// from elsewhere does not replace the package's file.
fn install_binary(sys: &Sys, exe: &std::path::Path, out: &mut dyn Write) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let target = sys.path(INSTALLED_BINARY);
    // Same inode, not same path: /usr/sbin may be a link to /usr/bin.
    let same = matches!((std::fs::metadata(exe), std::fs::metadata(&target)), (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino());
    if same {
        return Ok(());
    }
    if packaged(sys) {
        say!(out, "    the service runs {INSTALLED_BINARY} from the lgp package, not {}", exe.display());
    } else if !sys.dry_run {
        // A new file renamed into place: a copy over the binary a running daemon
        // executes fails (ETXTBSY), and one cut short leaves a broken binary.
        let binary = std::fs::read(exe).with_context(|| format!("cannot read {}", exe.display()))?;
        crate::sys::write_atomic(&target, &binary, 0o755).with_context(|| format!("cannot install {INSTALLED_BINARY}"))?;
    }
    Ok(())
}

/// The files join writes (and leave restores). Units come from the package
/// when it is installed; join writes its own copies only when they are missing.
/// `st` is the state as an earlier, failed attempt left it: a file that attempt
/// wrote stays wanted.
fn join_files(sys: &Sys, st: &State, distro: &Distro, sssd: &str, krb5: &str) -> Result<Vec<DesiredFile>> {
    let mut desired = vec![DesiredFile::new("/etc/krb5.conf", krb5, 0o644), DesiredFile::new("/etc/sssd/sssd.conf", sssd, 0o600)];
    for (name, text) in units::UNITS {
        if !sys.exists(format!("{}/{name}", units::PACKAGE_UNIT_DIR)) {
            desired.push(DesiredFile::new(format!("{}/{name}", units::JOIN_UNIT_DIR), text, 0o644));
        }
    }
    // Writing nsswitch.conf on an authselect system would replace its symlink
    // with a file; the custom/lgp profile adds sss there instead.
    // On SUSE with only /usr/etc/nsswitch.conf, the file written is a new one,
    // which leave deletes.
    // After a failed attempt the file already has `sss`, from that attempt: it stays
    // as it is (left out, it would go back to the original without `sss`).
    if !pam_setup::uses_authselect(sys, distro) {
        let text = pam_setup::nsswitch_text(sys)?;
        let earlier = st.files.get(NSSWITCH).is_some_and(|m| m.owner == OWNER);
        let wanted = text.as_deref().and_then(pam_setup::nsswitch_with_sss).or(text.filter(|_| earlier));
        if let Some(ns) = wanted {
            desired.push(DesiredFile::new(NSSWITCH, ns, 0o644));
        }
    }
    if distro.family == Family::Debian {
        desired.push(DesiredFile::new(units::DEBIAN_PAM_PROFILE_PATH, units::DEBIAN_PAM_PROFILE, 0o644));
    }
    Ok(desired)
}

/// Stops SSSD and deletes its caches. nss_sss reads the memory cache in
/// /var/lib/sss/mc itself, so without this `id` keeps answering for domain
/// users after leave. When SSSD was in use before join, only this domain's
/// databases go (none when the domain is not known).
fn clear_sssd(sys: &Sys, domain: Option<&str>, all: bool, warnings: &mut Vec<String>) {
    if sys.have("sss_cache") {
        let _ = sys.exec(Cmd::new("sss_cache").arg("-E"));
    }
    let _ = sys.exec(systemctl(["stop", "sssd"]));
    if sys.dry_run {
        return;
    }
    let domain = domain.map(str::to_ascii_lowercase);
    for (dir, every) in [("/var/lib/sss/mc", true), ("/var/lib/sss/db", all)] {
        let Ok(entries) = std::fs::read_dir(sys.path(dir)) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if e.file_type().is_ok_and(|t| t.is_file()) && (every || domain.as_deref().is_some_and(|d| name.contains(d))) {
                if let Err(err) = std::fs::remove_file(e.path()) {
                    warnings.push(format!("cannot remove {dir}/{name}: {err}"));
                }
            }
        }
    }
}

/// Users some user-scope CSE still holds files or state for.
fn users_with_state(st: &State) -> BTreeSet<String> {
    crate::cse::all().iter().filter(|c| c.scope() == Scope::User).flat_map(|c| st.users_of(c.id())).collect()
}

/// What policy is still applied after a full revert, one line each: files lgp
/// still manages, CSE records, a service restart that failed, and preference
/// items whose removal is pending, with the reason (a safety rail's refusal, or
/// an error). Preference items applied "once" are memory, not changes, and are
/// not listed. A record its extension could not read (`unreadable`) is listed
/// whatever it holds: what it records was not reverted.
fn leftovers(st: &State, unreadable: &BTreeSet<String>) -> Vec<String> {
    let mut out: Vec<String> = st.files.keys().map(|f| format!("{f} (still managed by lgp)")).collect();
    for (k, v) in &st.cse {
        if k.as_str() == OWNER || crate::cse::gpp::is_runonce_key(k) {
            continue;
        }
        if unreadable.contains(k) {
            out.push(format!("{k} (its record could not be read, so nothing it records was reverted)"));
            continue;
        }
        if !state::holds_records(v) {
            continue;
        }
        if let Some(why) = crate::cse::certs::pending_update(v).filter(|_| k == "trusted-roots") {
            out.push(format!("{k}: {why}"));
            continue;
        }
        // A service that may still run with lgp's settings (`state::reload_pending`),
        // then what else the CSE holds (dnf's timer enablement to put back...).
        let mut rest = v.clone();
        if let Some(why) = rest.as_object_mut().and_then(|o| o.remove("reload_pending")).and_then(|w| w.as_str().map(str::to_owned)) {
            out.push(format!("{k}: {why}; until it restarts the service keeps lgp's settings: fix that, so that it can restart"));
            if !state::holds_records(&rest) {
                continue;
            }
        }
        match crate::cse::gpp::pending_removals(&rest) {
            Some(items) if !items.is_empty() => out.extend(items.into_iter().map(|i| format!("{k}: {i}"))),
            _ => out.push(format!("{k} (records left to revert)")),
        }
    }
    out
}

fn leftovers_warning(unfinished: &[String]) -> String {
    format!(
        "policy was not fully reverted:\n      - {}\n    Fix what is named above (in GPMC, or on this computer), then run `lgp leave` again; \
         or run `lgp leave --keep-policy` to leave with it in place. Kept {} and {} so that `lgp leave` can finish it.",
        unfinished.join("\n      - "),
        STATE_FILE,
        crate::config::CONFIG_PATH
    )
}

/// The drives lgp mapped, per user, for [`leave_preferences`]: read before leave
/// stops anything, so that a record that does not read ends leave there.
fn drive_records(sys: &Sys) -> Result<Vec<(String, Vec<crate::cse::gpp::drives::Record>)>> {
    use crate::cse::gpp::{drives, Records};
    let st = State::load(sys)?;
    let mut users: BTreeSet<String> = st.users_of("gpp-drives");
    users.extend(drives::runtime_users(sys));
    let mut out = Vec::new();
    for name in users {
        let records: Records<drives::Record> = st.cse_get(&format!("gpp-drives:{name}"))?;
        out.push((name, records.items.into_values().map(|r| r.record).collect()));
    }
    Ok(out)
}

/// For `lgp leave`, before the revert: disconnects every drive lgp mapped
/// (`drives`, from [`drive_records`]) and removes its home links, and removes
/// every lgp scheduled task unit, preference items without removePolicy
/// included (a plain refresh never removes those). Returns what it did and
/// what it could not do.
fn leave_preferences(sys: &Sys, drives: Vec<(String, Vec<crate::cse::gpp::drives::Record>)>) -> Vec<String> {
    use crate::cse::gpp::{drives, scheduled_tasks};
    let mut lines = Vec::new();
    for (name, records) in drives {
        let user = crate::pam::lookup_user(sys, &name).ok().flatten().unwrap_or(UserInfo { name, uid: 0, gid: 0, home: String::new() });
        let (done, failed) = drives::leave(sys, &user, &records);
        lines.extend(done.into_iter().map(|d| format!("Drive Maps: {d}")));
        lines.extend(failed.into_iter().map(|f| format!("Drive Maps: FAILED: {f}")));
    }
    match scheduled_tasks::remove_all(sys) {
        Ok(done) => lines.extend(done.into_iter().map(|d| format!("Scheduled Tasks: {d}"))),
        Err(e) => lines.push(format!("Scheduled Tasks: FAILED: {e:#}")),
    }
    lines
}

/// What `lgp leave` prints for the revert, one line each: every extension's error,
/// changes and warnings (a warning names what the revert had to leave in place).
pub(crate) fn revert_report(results: Vec<CseResult>) -> Vec<String> {
    let mut out = Vec::new();
    for r in results {
        if r.status == CseStatus::Error {
            out.push(format!("{}: {}", r.name, r.detail.unwrap_or_default()));
        }
        out.extend(r.changes.into_iter().map(|c| format!("{}: {c}", r.name)));
        out.extend(r.warnings.into_iter().map(|w| format!("{}: warning: {w}", r.name)));
    }
    out
}

/// Leaves the domain, printing its progress on `out`. With `-U`, the computer
/// account is deleted through the preferred domain controller when it
/// answers, else (or when it fails as [`delete_elsewhere`] allows) through the
/// one adcli finds, within [`DELETE_SECS`]. The preferred one must answer
/// `adcli info` and accept a connection on its LDAP port, and its attempt
/// gets a third of the time left; adcli's discovery has a bounded connect
/// time ([`discover::adcli`]). When it could not be deleted, the
/// local leave still finishes (lgp.toml is not kept for a retry, which would
/// make lgp think the computer is still joined), a warning says how to delete
/// it by hand, and leave fails (exit 1); one that is already gone is no failure
/// ([`no_such_account`]). Without lgp.toml, leave undoes a
/// failed join ([`leave_failed_join`]). A join or leave in progress is waited
/// for first (the join lock, #142); the refresh lock is taken only after the
/// password is read. From the refresh lock on it holds [`Steps`]: a SIGHUP
/// does not stop it, and Ctrl-C or SIGTERM stop it only before it puts back
/// PAM, SSSD and join's files (the same command run again, [`leave_command`],
/// finishes it); a failed join's leave runs to the end.
pub fn leave(sys: &Sys, args: &LeaveArgs, out: &mut dyn Write) -> Result<()> {
    // A join or leave in progress is waited for, all of it (#142): lgp.toml and
    // join's record are read under the join lock (only join and leave create or
    // remove them), so a join half done is never taken for a failed one, nor for
    // no join.
    let _joining = join_lock(sys, out)?;
    let Some(cfg) = Config::load(sys)? else {
        return leave_failed_join(sys, args, out);
    };
    readable_record(sys)?;
    // Before the refresh lock: a logon is not held up while the admin types.
    let password = match &args.user {
        Some(u) => Some(read_password(&format!("Password for {}@{}: ", login_name(u), cfg.realm), args.password_stdin)?),
        None => None,
    };
    // The refresh lock is held from before the daemon stops until lgp's PAM hook
    // is gone: no refresh (the daemon's background refresh of a logged-on user
    // waiting for the lock, a logon) can write policy back after the revert. The
    // daemon is stopped with the lock held, so it is not in a refresh; a refresh
    // under way is waited for.
    let lock = crate::engine::lock(sys)?;
    // From the first change after the lock to the end: no SIGHUP stops leave,
    // and Ctrl-C and SIGTERM stop it only at its one check below. Not over the
    // waits before (the prompt, the lock): Ctrl-C ends lgp there at once.
    let steps = Steps::hold();
    // Under the lock, before anything stops: a drive record that does not read ends leave here.
    let drives = if args.keep_policy { Vec::new() } else { drive_records(sys)? };
    let _ = sys.exec(systemctl(["stop", "lgp.service"]));
    let mut unreadable = BTreeSet::new();
    if !args.keep_policy {
        step(out, "Reverting Group Policy settings");
        // Leaving the domain leaves no domain-defined task running and no share
        // mounted, also those of preference items without removePolicy.
        let mut lines = leave_preferences(sys, drives);
        let engine = Engine::new(sys, Some(&cfg));
        let (mut results, unread) = engine.revert(Scope::Machine, None)?;
        unreadable.extend(unread);
        // User policy too (logon scripts): every user the state still holds something for.
        for name in users_with_state(&State::load(sys)?) {
            // A user SSSD cannot resolve gets a name-only fallback (uid 0 = unknown). Logon
            // scripts and the user's environment variable file revert by name and state, drive
            // maps by the paths they recorded; preference Files, Folders and Shortcuts never
            // touch a user's files as uid 0: their records stay, and the leftovers check below
            // names them.
            let user = crate::pam::lookup_user(sys, &name).ok().flatten().unwrap_or(UserInfo { name, uid: 0, gid: 0, home: String::new() });
            let (user_results, unread) = engine.revert(Scope::User, Some(&user))?;
            results.extend(user_results);
            unreadable.extend(unread);
        }
        for line in lines.drain(..) {
            say!(out, "    {line}");
        }
        for line in revert_report(results) {
            say!(out, "    {line}");
        }
    }
    // Its stop runs the shutdown scripts (lgp-scripts.service): a call that
    // timed out may have left them running, so their folder stays.
    let stopped = sys.exec(systemctl(["disable", "--now", "lgp.service", "lgp-scripts.service"]).timeout_secs(SCRIPTS_STOP_SECS));
    let scripts_running = stopped.as_ref().is_ok_and(CmdOut::timed_out);
    // The only stop: from here leave puts the computer's own configuration back,
    // and one stopped part way through that would be neither joined nor left.
    steps.check(&leave_part_way(args))?;
    steps.no_stop_ahead();

    let mut st = State::load(sys)?;
    let mut js: JoinState = st.cse_get(OWNER)?;
    let mut warnings = Vec::new();
    restore_pam(sys, &js, &mut warnings, out);
    drop(lock);

    // The computer account `-U` asked to delete, when it could not be: the
    // local leave still finishes, and leave then fails (exit 1).
    let mut undeleted = None;
    if let (Some(user), Some(pw)) = (&args.user, password) {
        step(out, &format!("Deleting computer account {}", cfg.computer_account));
        let delete = |dc: Option<&str>, secs: u64| {
            let mut cmd = discover::adcli("delete-computer", cfg.network_timeout_secs).args([
                &format!("--domain={}", cfg.domain),
                &format!("--login-user={}", login_name(user)),
                "--stdin-password",
            ]);
            if let Some(dc) = dc {
                cmd = cmd.arg(format!("--domain-controller={dc}"));
            }
            // adcli that cannot be started is a delete that failed like any
            // other (never tried again: no code of delete_elsewhere): the
            // local leave still finishes.
            sys.exec(cmd.args(["--", cfg.computer_name()]).stdin(format!("{pw}\n")).timeout_secs(secs)).unwrap_or_else(|e| CmdOut {
                code: -1,
                stdout: String::new(),
                stderr: format!("{e:#}"),
            })
        };
        // Every attempt's time comes out of DELETE_SECS, so that the step's
        // worst case stays what it was without a preferred domain controller.
        let mut left = DELETE_SECS;
        let mut through = None;
        if let Some(preferred) = cfg.domain_controller.as_deref() {
            // Its `adcli info`, then its LDAP port: adcli's connection to a
            // named domain controller has no bound of its own (discover::adcli).
            left -= discover::preferred_info_secs(cfg.network_timeout_secs);
            let answers = discover::preferred_info(sys, &cfg.domain, preferred, cfg.network_timeout_secs).and_then(|_| {
                left -= discover::connect_timeout_secs(cfg.network_timeout_secs);
                discover::ldap_port_accepts(preferred, cfg.network_timeout_secs)
            });
            match answers {
                Ok(()) => through = Some(preferred),
                Err(e) => warnings.push(discover::preferred_dc_warning(
                    preferred,
                    &discover::one_line(&e),
                    "deleting the computer account through the domain controller adcli finds instead",
                )),
            }
        }
        let deleted = match through {
            Some(dc) => {
                // A third of the time: one that accepts the connection and
                // then answers nothing leaves the rest to the fallback.
                let first = delete(Some(dc), left / 3);
                if first.ok() || !delete_elsewhere(first.code) {
                    first
                } else {
                    let why = first.error_text();
                    warnings.push(format!(
                        "the preferred domain controller {dc} did not delete the computer account ({}); deleting it through the domain controller adcli finds instead",
                        why.lines().next().unwrap_or_default()
                    ));
                    delete(None, left - left / 3)
                }
            }
            None => delete(None, left),
        };
        if no_such_account(&deleted) {
            say!(
                out,
                "    the computer account {} is not in {}: it was deleted before, or the domain controller asked does not have it yet",
                cfg.computer_name(),
                cfg.domain
            );
        } else if !deleted.ok() {
            warnings.push(not_deleted_warning(&cfg.domain, cfg.computer_name(), &deleted.error_text()));
            undeleted = Some(cfg.computer_name().to_owned());
        }
    }

    step(out, "Stopping SSSD and clearing its caches");
    clear_sssd(sys, Some(&cfg.domain), !js.sssd_was_enabled, &mut warnings);

    restore_join_files(sys, &mut st, &mut js, &mut warnings, out)?;
    restore_package_marks(sys, &mut st, &mut js, &mut warnings);
    // Without --keep-policy every policy change should be undone by now. If something
    // is left (a file not released, a CSE record such as packages lgp installed), keep
    // what another `lgp leave` needs to finish the job: the state with join's own
    // record, and lgp.toml (leave refuses to run without it), and say what is left and
    // why (a preference removal a safety rail refused names the reason). Preference
    // items applied "once" are memory, not changes, and preference items without
    // "Remove this item when it is no longer applied" are never reverted: both stay.
    let unfinished = leftovers(&st, &unreadable);
    let retry = !args.keep_policy && !unfinished.is_empty();
    if !retry {
        st.cse.remove(OWNER);
    }
    // Join's placeholder for pam_env, unless the Environment policy still manages it (--keep-policy).
    if !st.files.contains_key(PAM_ENV_FILE) {
        sys.remove_file(PAM_ENV_FILE)?;
    }
    if retry {
        warnings.push(leftovers_warning(&unfinished));
        st.save(sys)?;
    } else if args.keep_policy {
        // The state is what lets the policy be reverted later.
        st.save(sys)?;
    } else {
        State::delete(sys)?;
    }
    restore_keytab_and_sssd(sys, &js, &mut warnings)?;
    if !retry {
        sys.remove_file(crate::config::CONFIG_PATH)?;
    }
    if !sys.dry_run {
        // Only when empty: /etc/lgp/local (Local Group Policy) stays.
        let _ = std::fs::remove_dir(sys.path("/etc/lgp"));
        state_paths::remove_rsop_and_scripts(sys, !scripts_running);
        let _ = std::fs::remove_dir_all(sys.path(CACHE_DIR));
        for ccache in [MACHINE_CCACHE, WATCH_CCACHE] {
            let _ = std::fs::remove_file(sys.path(ccache));
        }
        // Only when nothing else is left in it (a kept state.json, a file of the admin's).
        state_paths::remove_dir_if_empty(sys);
    }
    if scripts_running {
        warnings.push(state_paths::scripts_kept(SCRIPTS_STOP_SECS / 60));
    }
    for w in &warnings {
        say!(out, "    warning: {w}");
    }
    if retry {
        say!(out, "Left {} with policy still to revert: fix the warnings above, then run `lgp leave` again.", cfg.domain);
    } else if undeleted.is_some() {
        say!(
            out,
            "Left {} on this computer, but its computer account is still in the domain. {INSTALLED_BINARY} was kept so the computer can join again.",
            cfg.domain
        );
    } else {
        say!(out, "Left {}. {INSTALLED_BINARY} was kept so the computer can join again.", cfg.domain);
    }
    if let Some(name) = undeleted {
        // lgp.toml is gone (unless policy is left to revert): another `lgp leave
        // -U` cannot retry the delete, so the warning says how to do it by hand.
        bail!("the computer account {name} was not deleted from {}: delete it by hand (see the warning above)", cfg.domain);
    }
    Ok(())
}

/// The warning when `lgp leave -U` could not delete the computer account
/// `name` from `domain` (adcli's `error`, on one line), with how to delete it
/// by hand: once leave has finished, lgp.toml is gone, so another `lgp leave
/// -U` cannot.
fn not_deleted_warning(domain: &str, name: &str, error: &str) -> String {
    let why = error.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ");
    format!("could not delete the computer account {name} ({why}); delete it by hand: {}", delete_by_hand(domain, name))
}

/// The commands that delete the computer account `name` from `domain` by hand.
fn delete_by_hand(domain: &str, name: &str) -> String {
    format!("`adcli delete-computer --domain={domain} {name}`, or `Remove-ADComputer {name}` on Windows")
}

/// Leave's PAM step: SSSD and lgp's hook out of PAM, as join's record says
/// (the authselect profile from before join selected again). Leave must get to
/// the end even when it fails: a warning says so.
fn restore_pam(sys: &Sys, js: &JoinState, warnings: &mut Vec<String>, out: &mut dyn Write) {
    step(out, "Removing SSSD and the lgp hook from PAM");
    if let Err(e) = pam_setup::restore(sys, &js.pam, js.before.as_ref(), &js.pam_files, warnings) {
        warnings.push(format!("PAM was not restored: {e:#}"));
    }
}

/// Leave's step for the files join changed: its files back as their backups
/// were (krb5.conf, sssd.conf, the units), `sss` out of nsswitch.conf, and the
/// /etc/hosts line put back. The line leaves the record in `st` once put back,
/// so that a leave run again does not put it back over a later edit.
fn restore_join_files(sys: &Sys, st: &mut State, js: &mut JoinState, warnings: &mut Vec<String>, out: &mut dyn Write) -> Result<()> {
    step(out, "Restoring Kerberos, SSSD and NSS configuration");
    let mut changes = Vec::new();
    state::sync_files(sys, st, OWNER, &[], &mut changes, None)?;
    if let Err(e) = pam_setup::restore_nsswitch(sys, js.before.as_ref(), warnings) {
        warnings.push(format!("/etc/nsswitch.conf was not restored: {e:#}"));
    }
    if let Some(edit) = js.hosts.take() {
        match hosts::put_back(sys, &edit) {
            Ok(true) => {
                say!(out, "    {HOSTS}: put back `{}`", edit.original);
            }
            Ok(false) => warnings.push(format!("{HOSTS}: the line lgp join wrote (`{}`) was changed since, so it was left as it is", edit.written)),
            Err(e) => {
                warnings.push(format!("{HOSTS} was not restored: {e:#}"));
                js.hosts = Some(edit);
            }
        }
        // A leave run again (policy left to revert) does not try it twice.
        st.cse_set(OWNER, js);
    }
    Ok(())
}

/// Leave's step for the packages join marked as installed by the user: marked as
/// dependencies again, as they were ([`package_marks`]). Once, as the /etc/hosts
/// line: a leave run again does not mark over what the admin changed since.
fn restore_package_marks(sys: &Sys, st: &mut State, js: &mut JoinState, warnings: &mut Vec<String>) {
    let Some(marked) = js.marked.replace(Vec::new()).filter(|m| !m.is_empty()) else { return };
    warnings.extend(package_marks::put_back(sys, &Distro::detect(sys), &marked));
    st.cse_set(OWNER, js);
}

/// Leave's last steps on the system: the keytab removed when join made it,
/// join's hand-off to its first refresh removed (the service never started),
/// systemd reloaded, and SSSD restarted or disabled as it was before join.
fn restore_keytab_and_sssd(sys: &Sys, js: &JoinState, warnings: &mut Vec<String>) -> Result<()> {
    if !js.keytab_existed {
        sys.remove_file("/etc/krb5.keytab")?;
    }
    if let Err(e) = sys.remove_file(crate::ad::join_dc::JOIN_DC) {
        warnings.push(format!("{e:#}"));
    }
    let _ = sys.exec(systemctl(["daemon-reload"]));
    if js.sssd_was_enabled {
        let _ = sys.exec(systemctl(["restart", "sssd"]));
    } else {
        let _ = sys.exec(systemctl(["disable", "--now", "sssd"]));
    }
    Ok(())
}

/// `lgp leave` without lgp.toml. Join's record without it is a failed join's
/// ([`record_before_join`]) when [`PENDING_BEFORE`], which a successful join
/// removes, is still there, and no successful join's Group Policy shows
/// ([`domain_policy_applied`]); any other record (lgp.toml removed by hand from
/// a joined computer) is refused, and no record is not joined, as before. Under
/// the join lock, which [`leave`] took before it read lgp.toml (a join in
/// progress holds it), and the refresh lock, leave puts back what the record says the attempt
/// changed, through leave's own steps: PAM and NSS, SSSD, join's files and the
/// /etc/hosts line, the keytab; then removes the record and [`PENDING_BEFORE`].
/// A failed join applied no Group Policy (its first refresh starts after
/// lgp.toml is written), so none is reverted, and the state of Local Group
/// Policy stays. The computer account is not deleted: without lgp.toml there is
/// no domain configuration to reach a domain controller with. When the attempt
/// may have made the account ([`failed_join_account`]), a warning names it and
/// how to delete it by hand; with `-U`, which asked for that delete, leave then
/// fails (exit 1), after the local undo.
fn leave_failed_join(sys: &Sys, args: &LeaveArgs, out: &mut dyn Write) -> Result<()> {
    if !State::load(sys)?.cse.contains_key(OWNER) {
        return Config::require(sys).map(drop);
    }
    // No refresh runs while join's changes are put back (a logon's PAM hook, Local Group Policy).
    let _lock = crate::engine::lock(sys)?;
    // Its few local steps run to the end: SIGHUP, Ctrl-C and SIGTERM do not stop it.
    let steps = Steps::hold();
    steps.no_stop_ahead();
    let mut st = State::load(sys)?;
    let mut js: JoinState = st.cse_get(OWNER)?;
    let successful = if sys.exists(PENDING_BEFORE) { domain_policy_applied(sys) } else { Some(format!("{PENDING_BEFORE} is gone")) };
    if let Some(why) = successful {
        bail!(
            "{} is missing, but join's record is from a successful join ({why}), not a failed one, so leave would strand its Group Policy: \
             put {0} back (it needs domain, realm and computer_account) and run `lgp leave`, or run `lgp join <domain>` again, then `lgp leave`",
            crate::config::CONFIG_PATH
        );
    }
    say!(out, "This computer is not joined to a domain: putting back what a failed `lgp join` changed");
    // Read before the keytab and join's files are gone.
    let FailedJoinAccount { may_exist: account_may_exist, name, realm } = failed_join_account(sys, &st, &js);
    let domain = realm.map(|r| r.to_ascii_lowercase());
    // Join writes its pam_env placeholder just before it sets up PAM. A record
    // without `pam` after that does not say what PAM setup did: it failed part
    // way (pam-config), or an older lgp recorded it only with lgp.toml.
    let pam_unknown = js.pam.is_empty() && sys.exists(PAM_ENV_FILE) && !st.files.contains_key(PAM_ENV_FILE);
    let family = Distro::detect(sys).family;
    let mut warnings = Vec::new();
    restore_pam(sys, &js, &mut warnings, out);
    if js.pam.is_empty() {
        // Join set up no PAM, but the package install may have (REV-join-sssd-1).
        pam_setup::disable_package_profiles(sys, family, js.before.as_ref(), &mut warnings);
    }
    if pam_unknown {
        let how = match family {
            Family::Debian => "`pam-auth-update`",
            Family::RedHat => "`authselect current`",
            Family::Suse => "`pam-config -q`",
            _ => "the files in /etc/pam.d",
        };
        warnings.push(format!("PAM may be partly set up by join: check it with {how}"));
    }
    step(out, "Stopping SSSD and clearing its caches");
    clear_sssd(sys, domain.as_deref(), !js.sssd_was_enabled, &mut warnings);
    restore_join_files(sys, &mut st, &mut js, &mut warnings, out)?;
    restore_package_marks(sys, &mut st, &mut js, &mut warnings);
    st.cse.remove(OWNER);
    // Join's placeholder for pam_env, unless Local Group Policy's Environment policy manages it.
    if !st.files.contains_key(PAM_ENV_FILE) {
        sys.remove_file(PAM_ENV_FILE)?;
    }
    if st.files.is_empty() && st.cse.is_empty() {
        State::delete(sys)?;
    } else {
        st.save(sys)?;
    }
    sys.remove_file(PENDING_BEFORE)?;
    restore_keytab_and_sssd(sys, &js, &mut warnings)?;
    if !sys.dry_run {
        // Only when empty: /etc/lgp/local (Local Group Policy) and its state stay.
        let _ = std::fs::remove_dir(sys.path("/etc/lgp"));
        state_paths::remove_dir_if_empty(sys);
    }
    let (domain, name) = (domain.as_deref().unwrap_or("<domain>"), name.as_deref().unwrap_or("<computer name>"));
    if account_may_exist {
        warnings.push(format!(
            "the failed join's computer account {name} may still be in {domain}, and without lgp.toml leave cannot delete it; delete it by hand: {}",
            delete_by_hand(domain, name)
        ));
    } else if args.user.is_some() {
        warnings.push(
            "-U: no computer account was deleted: without lgp.toml leave deletes none, and the failed join stopped at `adcli join` or before, so it most likely made none"
                .into(),
        );
    }
    for w in &warnings {
        say!(out, "    warning: {w}");
    }
    let except = if pam_unknown { ", except perhaps PAM (see the warning above)" } else { "" };
    let account = if account_may_exist { ", but its computer account may still be in the domain" } else { "" };
    say!(out, "Put back what the failed join changed{except}{account}.");
    if account_may_exist && args.user.is_some() {
        bail!("the computer account {name} was not deleted from {domain}: lgp leave cannot delete it after a failed join; delete it by hand (see the warning above)");
    }
    Ok(())
}

/// What shows Group Policy from a domain on a computer without lgp.toml, if
/// anything: a successful join, whose policy a failed-join leave would strand.
/// Fail-safe: a computer result that does not read (damaged, or a newer lgp's)
/// may have applied a GPO. A failed join never caches a GPO or enables
/// lgp.service (the package does not either), and a leave removes and disables
/// both. Policy records are no sign: `lgp leave --keep-policy` keeps a domain's.
fn domain_policy_applied(sys: &Sys) -> Option<String> {
    match crate::rsop::load(sys, "machine") {
        Ok(Some(r)) if r.applied.iter().any(|g| g.guid != "Local") => return Some("the last computer result applied a GPO".into()),
        Ok(_) => {}
        Err(e) => return Some(format!("the last computer result does not read, so it may have applied a GPO: {e:#}")),
    }
    let cache = format!("{CACHE_DIR}/gpo");
    if std::fs::read_dir(sys.path(&cache)).is_ok_and(|mut d| d.next().is_some()) {
        return Some(format!("GPOs are cached in {cache}"));
    }
    // No systemctl to ask: no unit enabled.
    let enabled = sys.query(systemctl(["is-enabled", "--quiet", "lgp.service"])).is_ok_and(|o| o.ok());
    enabled.then(|| "lgp.service is enabled".into())
}

/// Whether a failed join may have left its computer account in the domain,
/// and the account's name (without its `$`) and realm where known.
struct FailedJoinAccount {
    may_exist: bool,
    name: Option<String>,
    realm: Option<String>,
}

/// The one judgment of whether the failed join recorded in `js` (and `st`) made
/// a computer account, which both leave's warning and its `-U` message follow
/// (#198). It did when join recorded the account ([`JoinState::account`],
/// saved right after `adcli join` succeeded), and may have when adcli was asked
/// for one and join did not record its answer ([`JoinState::asked`]); for a
/// record with neither (an earlier lgp's, or a join that stopped or failed
/// before that) it may have
/// when the attempt wrote the keytab or got past `adcli join` (join's files
/// are recorded only after it). The name and realm come from the record, else
/// from the keytab ([`account_from_keytab`]).
fn failed_join_account(sys: &Sys, st: &State, js: &JoinState) -> FailedJoinAccount {
    if let Some(a) = js.account.as_ref().or(js.asked.as_ref()) {
        return FailedJoinAccount { may_exist: true, name: Some(a.computer.clone()), realm: Some(a.realm.clone()) };
    }
    let made_keytab = !js.keytab_existed && sys.exists("/etc/krb5.keytab");
    let may_exist = made_keytab || st.files.values().any(|m| m.owner == OWNER);
    let (name, realm) = account_from_keytab(sys, st, made_keytab);
    FailedJoinAccount { may_exist, name, realm }
}

/// The computer account (without its `$`) and the realm of a failed join, read
/// from the system. The realm is that of the krb5.conf join wrote (join's in
/// `st`), else, when the attempt wrote the keytab (`made_keytab`), the keytab's;
/// the account is the keytab's last `NAME$` principal of that realm. A keytab
/// from before join gives no realm of its own: it may be another domain's.
fn account_from_keytab(sys: &Sys, st: &State, made_keytab: bool) -> (Option<String>, Option<String>) {
    let joins = st.files.get("/etc/krb5.conf").is_some_and(|m| m.owner == OWNER);
    let text = if joins { sys.read_string_opt("/etc/krb5.conf").ok().flatten() } else { None };
    let conf_realm = text
        .and_then(|t| {
            t.lines().find_map(|l| l.trim().strip_prefix("default_realm").and_then(|v| v.trim_start().strip_prefix('=')).map(|r| r.trim().to_owned()))
        })
        .filter(|r| !r.is_empty());
    let principals = sys.read_opt("/etc/krb5.keytab").ok().flatten().map(|b| keytab_principals(&b)).unwrap_or_default();
    let accounts: Vec<(String, String)> = principals
        .into_iter()
        .filter_map(|(components, realm)| match components.as_slice() {
            [name] if name.ends_with('$') && name.len() > 1 => Some((name.trim_end_matches('$').to_owned(), realm)),
            _ => None,
        })
        .collect();
    let account = match &conf_realm {
        Some(r) => accounts.iter().rev().find(|(_, a)| a.eq_ignore_ascii_case(r)),
        None if made_keytab => accounts.last(),
        None => None,
    };
    let realm = conf_realm.clone().or_else(|| account.map(|(_, r)| r.clone()));
    (account.map(|(n, _)| n.clone()), realm)
}

/// The principals of an MIT keytab (format 0x0502, big-endian), as their name
/// components and realm, in order. What does not read (another format, a cut
/// entry) ends the list there.
fn keytab_principals(bytes: &[u8]) -> Vec<(Vec<String>, String)> {
    fn u16_at(at: &mut &[u8]) -> Option<usize> {
        let (n, rest) = at.split_first_chunk::<2>()?;
        *at = rest;
        Some(u16::from_be_bytes(*n).into())
    }
    fn counted(at: &mut &[u8]) -> Option<String> {
        let len = u16_at(at)?;
        let (s, rest) = at.split_at_checked(len)?;
        *at = rest;
        Some(String::from_utf8_lossy(s).into_owned())
    }
    // An entry: its component count, the realm, the components, then the key (not read).
    fn principal(mut at: &[u8]) -> Option<(Vec<String>, String)> {
        let count = u16_at(&mut at)?;
        let realm = counted(&mut at)?;
        let components = (0..count).map(|_| counted(&mut at)).collect::<Option<Vec<_>>>()?;
        Some((components, realm))
    }
    let mut out = Vec::new();
    let Some(mut rest) = bytes.strip_prefix(&[5, 2]) else { return out };
    while let Some((size, after)) = rest.split_first_chunk::<4>() {
        let size = i32::from_be_bytes(*size);
        let Some((entry, after)) = after.split_at_checked(size.unsigned_abs() as usize) else { break };
        rest = after;
        // A negative size is a hole left by a removed entry.
        if size > 0 {
            match principal(entry) {
                Some(p) => out.push(p),
                None => break,
            }
        }
    }
    out
}

mod package_marks;

/// `lgp join example.test -U Administrator --password-stdin --no-install`,
/// with `--dc` when `dc` is given: the join of dc_pin_tests and
/// silent_dc_tests.
#[cfg(test)]
fn example_test_join_args(dc: Option<&str>) -> JoinArgs {
    JoinArgs {
        domain: "example.test".into(),
        user: "Administrator".into(),
        ou: None,
        computer_name: None,
        dc: dc.map(str::to_owned),
        password_stdin: true,
        no_install: true,
        fully_qualified_names: false,
    }
}

#[cfg(test)]
mod authselect_retry_tests;
#[cfg(test)]
mod dc_pin_tests;
#[cfg(test)]
mod failed_join_leave_tests;
#[cfg(test)]
mod package_marks_tests;
#[cfg(test)]
mod retry_record_tests;
#[cfg(test)]
mod signal_tests;
#[cfg(test)]
mod silent_dc_tests;
#[cfg(test)]
mod sssd_own_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_paths::STATE_DIR;
    use crate::sys::testing::{self, install};

    /// The lab on Arch Linux (cloud image 2026-12-15): `lgp join` stopped at
    /// "pacman -S ... adcli: error: target not found: adcli". adcli is in the AUR
    /// only; join now says so before pacman runs, and leaves out what is installed,
    /// an adcli from the AUR included.
    #[test]
    fn arch_gets_adcli_from_the_aur() {
        let (_d, sys, fake) = testing::sys();
        let arch = Distro::from_os_release("ID=arch\nNAME=\"Arch Linux\"");
        fake.respond("pacman -Q", 1, "");
        let e = format!("{:#}", packages_to_install(&sys, &arch).unwrap_err());
        assert!(e.contains("install it from the AUR") && e.contains(ARCH_ADCLI), "{e}");
        assert!(!fake.ran("pacman -S"), "nothing installed before it stops");

        // adcli built from the AUR, sssd already there: the rest, from pacman.
        fake.respond("pacman -Q adcli", 0, "adcli 0.9.2-2");
        fake.respond("pacman -Q sssd", 0, "sssd 2.13.2-1");
        install(&sys, "adcli");
        assert_eq!(packages_to_install(&sys, &arch).unwrap(), ["krb5", "openldap", "smbclient", "cifs-utils"]);
        // adcli built by hand (no package): the program is enough.
        fake.respond("pacman -Q adcli", 1, "");
        assert!(!packages_to_install(&sys, &arch).unwrap().contains(&"adcli".to_owned()));
        // Everything installed: nothing to install.
        fake.respond("pacman -Q", 0, "x 1");
        assert!(packages_to_install(&sys, &arch).unwrap().is_empty());

        // Other families: the whole list, as before.
        let debian = Distro::from_os_release("ID=debian");
        assert_eq!(packages_to_install(&sys, &debian).unwrap(), required_packages(Family::Debian));
    }

    /// Leave's output, per extension: the error first, then the changes, then the
    /// warnings, so what the revert left in place is named after what it did.
    #[test]
    fn revert_report_lists_errors_changes_then_warnings() {
        let result = |name: &str, status, changes: &[&str], warnings: &[&str], detail: Option<&str>| CseResult {
            id: name.to_lowercase(),
            name: name.to_owned(),
            status,
            changes: changes.iter().map(|s| s.to_string()).collect(),
            warnings: warnings.iter().map(|s| s.to_string()).collect(),
            detail: detail.map(str::to_owned),
            items: Vec::new(),
        };
        let report = revert_report(vec![
            result("First", CseStatus::Error, &["undid a"], &["left b"], Some("failed c")),
            result("Second", CseStatus::Ok, &[], &["left d"], Some("ignored, not an error")),
            result("Third", CseStatus::NotApplicable, &[], &[], None),
        ]);
        assert_eq!(report, ["First: failed c", "First: undid a", "First: warning: left b", "Second: warning: left d"]);
    }

    #[test]
    fn names_and_configs() {
        assert_eq!(default_computer_name("web-server-production-01.corp.example.com"), "WEB-SERVER-PROD");
        let k = krb5_conf("corp.example.com", "CORP.EXAMPLE.COM", true);
        assert!(k.starts_with("# Written") && k.contains("includedir /etc/krb5.conf.d/") && k.contains(".corp.example.com = CORP.EXAMPLE.COM"));
        let s = sssd_conf("corp.example.com", "CORP.EXAMPLE.COM", "web01.corp.example.com", false);
        assert!(s.contains("[domain/corp.example.com]\nid_provider = ad\n"));
        assert!(s.contains("use_fully_qualified_names = False\nfallback_homedir = /home/%u\n"));
    }

    #[test]
    fn nsswitch_is_left_to_authselect() {
        let (_d, sys, _fake) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/nsswitch.conf"), "passwd: files systemd\n").unwrap();
        let has_nsswitch = |d: &Distro| join_files(&sys, &State::default(), d, "", "").unwrap().iter().any(|f| f.path == "/etc/nsswitch.conf");
        let debian = Distro::from_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04");
        let rocky = Distro::from_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4");
        assert!(has_nsswitch(&debian));
        assert!(has_nsswitch(&rocky), "no authselect: lgp edits nsswitch.conf itself");
        install(&sys, "authselect");
        assert!(!has_nsswitch(&rocky));
    }

    /// AC1 (Tumbleweed, Leap 16: /usr/etc/nsswitch.conf only): join writes
    /// /etc/nsswitch.conf from the vendor file with `sss`; leave deletes it, as there
    /// was none, and the vendor file is never written.
    #[test]
    fn suse_vendor_nsswitch_gets_an_etc_copy_that_leave_deletes() {
        let (_d, sys, _fake) = testing::sys();
        let vendor = "passwd:\t\tcompat systemd\ngroup:\t\tcompat [SUCCESS=merge] systemd\nhosts:\t\tfiles dns\n";
        sys.write_file("/usr/etc/nsswitch.conf", vendor.as_bytes(), 0o644).unwrap();
        let tw = Distro::from_os_release("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"");
        let desired: Vec<DesiredFile> =
            join_files(&sys, &State::default(), &tw, "", "").unwrap().into_iter().filter(|f| f.path == "/etc/nsswitch.conf").collect();
        assert_eq!(desired[0].content, b"passwd:\t\tcompat systemd sss\ngroup:\t\tcompat [SUCCESS=merge] systemd sss\nhosts:\t\tfiles dns\n");
        let mut st = State::default();
        state::sync_files(&sys, &mut st, OWNER, &desired, &mut Vec::new(), None).unwrap();
        state::sync_files(&sys, &mut st, OWNER, &[], &mut Vec::new(), None).unwrap();
        assert!(!sys.exists("/etc/nsswitch.conf"));
        assert_eq!(std::fs::read_to_string(sys.path("/usr/etc/nsswitch.conf")).unwrap(), vendor);
    }

    /// The lab on Tumbleweed (docs/LAB.md, "Distribution matrix"): a join that failed
    /// after writing /etc/nsswitch.conf (SSSD did not start) was run again; the file
    /// had `sss` already, so the retry left it out of its files and deleted it, and no
    /// domain user was known. The retry keeps it; leave still restores the original.
    #[test]
    fn a_retried_join_keeps_the_nsswitch_conf_of_the_failed_attempt() {
        let tw = Distro::from_os_release("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"");
        let deb = Distro::from_os_release("ID=debian\nVERSION_ID=12");
        for (distro, etc_before) in [(&tw, None), (&deb, Some("passwd: files\ngroup: files\n"))] {
            let (_d, sys, _fake) = testing::sys();
            sys.write_file("/usr/etc/nsswitch.conf", b"passwd: compat\ngroup: compat\n", 0o644).unwrap();
            if let Some(t) = etc_before {
                sys.write_file(NSSWITCH, t.as_bytes(), 0o644).unwrap();
            }
            let mut st = State::default();
            let first = join_files(&sys, &st, distro, "", "").unwrap();
            state::sync_files(&sys, &mut st, OWNER, &first, &mut Vec::new(), None).unwrap();
            let written = std::fs::read_to_string(sys.path(NSSWITCH)).unwrap();
            assert!(written.contains("sss"), "{written}");

            let retry = join_files(&sys, &st, distro, "", "").unwrap();
            assert!(retry.iter().any(|f| f.path == NSSWITCH), "{distro:?}: the retry wants the file the first attempt wrote");
            state::sync_files(&sys, &mut st, OWNER, &retry, &mut Vec::new(), None).unwrap();
            assert_eq!(std::fs::read_to_string(sys.path(NSSWITCH)).unwrap(), written);

            state::sync_files(&sys, &mut st, OWNER, &[], &mut Vec::new(), None).unwrap();
            assert_eq!(sys.read_string_opt(NSSWITCH).unwrap().as_deref(), etc_before, "leave restores the file from before the first attempt");
        }
        // Not managed by an earlier attempt, a file that has `sss` is not join's to write.
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(NSSWITCH, b"passwd: files sss\ngroup: files sss\n", 0o644).unwrap();
        assert!(!join_files(&sys, &State::default(), &deb, "", "").unwrap().iter().any(|f| f.path == NSSWITCH));
    }

    /// A join that failed after adding lgp's PAM lines keeps their record for the next
    /// attempt, so leave still takes them out.
    #[test]
    fn a_retried_join_keeps_the_pam_files_record() {
        let mut st = State::default();
        let edited = vec![pam_setup::Edited { path: "/etc/pam.d/system-login".into(), copied: None }];
        st.cse_set(OWNER, &JoinState { pam: "arch".into(), pam_files: edited.clone(), ..Default::default() });
        assert_eq!(record_before_join(&st, BeforeJoin::default()).unwrap().pam_files, edited);
    }

    fn joined(sys: &Sys, js: &JoinState) {
        Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "UBU01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        }
        .save(sys)
        .unwrap();
        let mut st = State::default();
        st.cse_set(OWNER, js);
        st.save(sys).unwrap();
        for f in ["/var/lib/sss/mc/passwd", "/var/lib/sss/mc/group", "/var/lib/sss/db/cache_corp.example.com.ldb", "/var/lib/sss/db/cache_other.test.ldb"] {
            std::fs::create_dir_all(sys.path(f).parent().unwrap()).unwrap();
            std::fs::write(sys.path(f), b"x").unwrap();
        }
    }

    const KEEP_POLICY: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: true };
    const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };

    /// A joined machine whose state also holds a join file with a backup, a user's
    /// logon script, an RSOP and the machine ccache, as after a real session.
    fn joined_with_policy_state(sys: &Sys) {
        joined(sys, &JoinState { pam: "manual".into(), ..Default::default() });
        std::fs::write(sys.path("/etc/krb5.conf"), "original\n").unwrap();
        let mut st = State::load(sys).unwrap();
        let mut ch = Vec::new();
        state::sync_files(sys, &mut st, OWNER, &[DesiredFile::new("/etc/krb5.conf", "joined\n", 0o644)], &mut ch, None).unwrap();
        let script = DesiredFile::new(format!("{STATE_DIR}/scripts/user/jdoe/Logon/a.sh"), "#!/bin/sh\n", 0o755);
        state::sync_files(sys, &mut st, "user-scripts:jdoe", &[script], &mut ch, None).unwrap();
        // Join's pam_env placeholder, replaced by the Environment policy's variables.
        sys.write_file(PAM_ENV_FILE, environment::pam_env_placeholder().as_bytes(), 0o644).unwrap();
        state::sync_files(sys, &mut st, "environment", &[DesiredFile::new(PAM_ENV_FILE, "A=\"1\"\n", 0o644)], &mut ch, None).unwrap();
        st.save(sys).unwrap();
        for f in ["rsop/machine.json", "rsop/user-jdoe.json", "machine.ccache", "watch.ccache"] {
            std::fs::create_dir_all(sys.path(format!("{STATE_DIR}/{f}")).parent().unwrap()).unwrap();
            std::fs::write(sys.path(format!("{STATE_DIR}/{f}")), b"{}").unwrap();
        }
    }

    #[test]
    fn leave_removes_all_of_lgps_state_including_user_scope() {
        let (_d, sys, fake) = testing::sys();
        joined_with_policy_state(&sys);
        assert_eq!(users_with_state(&State::load(&sys).unwrap()), BTreeSet::from(["jdoe".to_owned()]));
        // A scheduled task and a mapped drive of preference items without removePolicy.
        for f in ["lgp-task-backup-0123abcd.service", "lgp-task-backup-0123abcd.timer"] {
            sys.write_file(format!("/etc/systemd/system/{f}"), b"[Unit]\n", 0o644).unwrap();
        }
        let drives = r#"{"user":"jdoe","uid":1500,"mounts":{"/media/jdoe/H":{"device":"//fs01/home/jdoe","session":"3"}}}"#;
        sys.write_file("/run/lgp/drives/jdoe.json", drives.as_bytes(), 0o600).unwrap();
        sys.write_file("/proc/self/mountinfo", b"40 22 0:50 / /media/jdoe/H rw - cifs //fs01/home/jdoe rw\n", 0o644).unwrap();
        let info = sys.path("/proc/self/mountinfo");
        fake.on_run("umount", move || std::fs::write(&info, "").unwrap());
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(!sys.exists("/etc/systemd/system/lgp-task-backup-0123abcd.timer") && !sys.exists("/etc/systemd/system/lgp-task-backup-0123abcd.service"));
        assert!(fake.ran(&format!("umount {}/media/jdoe/H", sys.path("/").display().to_string().trim_end_matches('/'))), "{:?}", fake.commands());
        assert!(!sys.exists("/run/lgp/drives/jdoe.json"));
        assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), "original\n");
        assert!(!sys.exists(STATE_DIR), "{STATE_DIR} survived leave");
        assert!(!sys.exists(PAM_ENV_FILE), "the pam_env file survived leave");
        // A join after this starts from an empty state.
        let st = State::load(&sys).unwrap();
        assert!(st.files.is_empty() && st.cse.is_empty());
        assert!(!sys.exists("/etc/lgp"), "an empty /etc/lgp survived leave");
    }

    /// User-scope Administrative Templates: each user's dconf database, its
    /// compiled file and runtime profile, and the user's variable file go, also
    /// for a user SSSD no longer resolves (uid unknown).
    #[test]
    fn leave_reverts_user_templates() {
        let (_d, sys, _fake) = testing::sys();
        install(&sys, "dconf");
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        let mut st = State::load(&sys).unwrap();
        let mut ch = Vec::new();
        let gnome = [
            DesiredFile::new("/etc/lgp/dconf/lgp-user-1500.d/90-lgp", "[org/gnome/shell]\nfavorite-apps=['firefox.desktop']\n", 0o644),
            DesiredFile::new("/etc/lgp/dconf/lgp-user-1500.d/locks/90-lgp", "/org/gnome/shell/favorite-apps\n", 0o644),
            DesiredFile::new("/run/dconf/user/1500", "user-db:user\nsystem-db:lgp-user-1500\n", 0o644),
        ];
        state::sync_files(&sys, &mut st, "gnome-user:jdoe", &gnome, &mut ch, None).unwrap();
        sys.write_file("/etc/dconf/db/lgp-user-1500", b"compiled", 0o644).unwrap();
        let env = DesiredFile::new("/etc/lgp/user-environment/1500.sh", "# lgp-user: jdoe\nexport EDITOR='nano'\n", 0o600);
        state::sync_files(&sys, &mut st, "environment-user:jdoe", &[env], &mut ch, None).unwrap();
        st.cse_set("environment-user:jdoe", &vec!["EDITOR".to_string()]);
        st.save(&sys).unwrap();
        assert_eq!(users_with_state(&st), BTreeSet::from(["jdoe".to_owned()]));

        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        for f in [
            "/etc/lgp/dconf/lgp-user-1500.d/90-lgp",
            "/etc/lgp/dconf/lgp-user-1500.d/locks/90-lgp",
            "/etc/dconf/db/lgp-user-1500",
            "/run/dconf/user/1500",
            "/etc/lgp/user-environment/1500.sh",
        ] {
            assert!(!sys.exists(f), "{f} survived leave");
        }
        assert!(!sys.exists("/etc/lgp/dconf"));
        assert!(!sys.exists(STATE_DIR), "leave left records behind");
    }

    /// Security Settings (computer) and user-scope Administrative Templates are
    /// both reverted by one `lgp leave`, before PAM is restored.
    #[test]
    fn leave_reverts_security_settings_and_user_templates() {
        let (_d, sys, fake) = testing::sys();
        // Debian: lgp takes its faillock lines out of PAM with pam-auth-update.
        install(&sys, "pam-auth-update");
        sys.write_file("/etc/os-release", b"ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n", 0o644).unwrap();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        sys.write_file(crate::cse::security::account::FAILLOCK_CONF, b"# the distribution's\n", 0o644).unwrap();
        let mut st = State::load(&sys).unwrap();
        let mut ch = Vec::new();
        let faillock = DesiredFile::new(crate::cse::security::account::FAILLOCK_CONF, "deny = 3\n", 0o644);
        state::sync_files(&sys, &mut st, crate::cse::security::ID, &[faillock], &mut ch, None).unwrap();
        let env = DesiredFile::new("/etc/lgp/user-environment/1500.sh", "# lgp-user: jdoe\nexport EDITOR='nano'\n", 0o600);
        state::sync_files(&sys, &mut st, "environment-user:jdoe", &[env], &mut ch, None).unwrap();
        st.cse_set("environment-user:jdoe", &vec!["EDITOR".to_string()]);
        st.save(&sys).unwrap();

        let (conf, user_file) = (sys.path(crate::cse::security::account::FAILLOCK_CONF), sys.path("/etc/lgp/user-environment/1500.sh"));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        fake.on_run("systemctl disable --now lgp.service", move || {
            *s.lock().unwrap() = Some((std::fs::read_to_string(&conf).unwrap(), user_file.exists()));
        });
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(*seen.lock().unwrap(), Some(("# the distribution's\n".to_owned(), false)), "both reverted before PAM is restored");
        assert!(!sys.exists(STATE_DIR), "leave left records behind");
    }

    /// The daemon stops before the revert, with the refresh lock held, and the
    /// lock is kept until lgp's PAM hook is gone: a background user refresh
    /// waiting for the lock cannot write policy back after the revert.
    #[test]
    fn leave_stops_the_daemon_before_the_revert_and_keeps_the_lock() {
        use std::os::fd::AsRawFd;
        use std::sync::{Arc, Mutex};
        let (_d, sys, fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        let mut st = State::load(&sys).unwrap();
        let env = DesiredFile::new("/etc/lgp/user-environment/1500.sh", "# lgp-user: jdoe\nexport EDITOR='nano'\n", 0o600);
        state::sync_files(&sys, &mut st, "environment-user:jdoe", &[env], &mut Vec::new(), None).unwrap();
        st.save(&sys).unwrap();

        let (file, lock) = (sys.path("/etc/lgp/user-environment/1500.sh"), sys.path("/run/lgp.lock"));
        let locked = move || {
            let f = std::fs::File::open(&lock).unwrap();
            // SAFETY: flock on a file descriptor we own.
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 }
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        for (cmd, what) in [("systemctl stop lgp.service", "stop"), ("systemctl disable --now lgp.service", "disable")] {
            let (seen, file, locked) = (seen.clone(), file.clone(), locked.clone());
            fake.on_run(cmd, move || seen.lock().unwrap().push((what, file.exists(), locked())));
        }
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        // (command, policy still in place, lock held)
        assert_eq!(*seen.lock().unwrap(), [("stop", true, true), ("disable", false, true)]);
        // Retried: a child another test forks may hold a copy of the descriptor until it execs.
        let free = (0..100).any(|_| {
            let free = !locked();
            if !free {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            free
        });
        assert!(free, "the lock is released at the end");
        let cmds = fake.commands();
        let stop = cmds.iter().position(|c| c == "systemctl stop lgp.service").unwrap();
        assert!(cmds.iter().position(|c| c.starts_with("systemctl disable --now lgp.service")).unwrap() > stop);
    }

    #[test]
    fn login_names_as_windows_admins_type_them() {
        assert_eq!(login_name("SSANDER\\svc-lgp"), "svc-lgp");
        assert_eq!(login_name("svc-lgp"), "svc-lgp");
        assert_eq!(login_name("svc-lgp@ssander.local"), "svc-lgp@ssander.local");
    }

    #[test]
    fn a_failed_join_attempt_keeps_the_state_from_before_it() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file("/etc/nsswitch.conf", b"passwd: files\ngroup: files\n", 0o644).unwrap();
        fake.respond("systemctl is-enabled", 1, "");
        let first = before_first_attempt(&sys, Family::Debian).unwrap();
        assert!(first.pam_nss.nsswitch_sss.is_empty());
        assert_eq!((first.sssd_was_enabled, first.keytab_existed), (false, false));
        // The attempt failed after libnss-sss added sss, sssd-common enabled SSSD
        // and adcli wrote the keytab; the retry keeps the first record.
        sys.write_file("/etc/nsswitch.conf", b"passwd: files sss\ngroup: files sss\n", 0o644).unwrap();
        fake.respond("systemctl is-enabled", 0, "");
        sys.write_file("/etc/krb5.keytab", b"computer account key", 0o600).unwrap();
        assert_eq!(before_first_attempt(&sys, Family::Debian).unwrap(), first);
        // After a successful join the record is gone and the next join starts
        // fresh, here with an SSSD set up (its sssd.conf).
        sys.remove_file(PENDING_BEFORE).unwrap();
        own_sssd_conf(&sys);
        let next = before_first_attempt(&sys, Family::Debian).unwrap();
        assert_eq!(next.pam_nss.nsswitch_sss, ["passwd", "group"]);
        assert_eq!((next.sssd_was_enabled, next.keytab_existed), (true, true));
    }

    /// REV-join-retry-1: join's record takes the keytab and SSSD from the record
    /// of before the first attempt, not from the system: a keytab the attempt
    /// made (and an SSSD its package install enabled) is not the computer's own,
    /// even with no earlier join record to say so.
    #[test]
    fn join_records_the_keytab_and_sssd_from_before_the_install() {
        let (_d, sys, fake) = testing::sys();
        fake.respond("systemctl is-enabled", 1, "");
        let before = before_first_attempt(&sys, Family::Debian).unwrap();
        fake.respond("systemctl is-enabled", 0, "");
        sys.write_file("/etc/krb5.keytab", b"computer account key", 0o600).unwrap();
        let js = record_before_join(&State::default(), before.clone()).unwrap();
        assert_eq!((js.keytab_existed, js.sssd_was_enabled), (false, false));
        assert_eq!(js.before, Some(before.pam_nss));

        // join-before.json removed after a failed attempt and measured again: the
        // failed attempt's join record still wins.
        let mut st = State::default();
        st.cse_set(OWNER, &js);
        let again = BeforeJoin { sssd_was_enabled: true, keytab_existed: true, ..Default::default() };
        let js = record_before_join(&st, again).unwrap();
        assert_eq!((js.keytab_existed, js.sssd_was_enabled), (false, false));
    }

    /// REV-join-retry-1: a join-before.json of format 1 (an older lgp's failed
    /// attempt) is brought to format 2 (golden fixture): PAM and NSS as written,
    /// SSSD and the keytab as that lgp would have measured them now (from the
    /// system; its join record, when it wrote one, wins in join's record), and
    /// the file is written again at format 2 so that a later attempt keeps
    /// them. A format-2 record reads back as written.
    #[test]
    fn state_version_join_before_format_1_migrates_to_2() {
        let format1 = include_bytes!("../tests/fixtures/state/join-before-format1.json");
        let migrated = include_str!("../tests/fixtures/state/join-before-format1-migrated.json");
        let (_d, sys, fake) = testing::sys();
        sys.write_file(PENDING_BEFORE, format1, 0o600).unwrap();
        sys.write_file("/etc/krb5.keytab", b"computer account key", 0o600).unwrap();
        // SSSD set up and enabled (without a configuration it migrates to not enabled: AC3, sssd_own_tests).
        own_sssd_conf(&sys);
        fake.respond("systemctl is-enabled", 0, "");
        let before = before_first_attempt(&sys, Family::Debian).unwrap();
        let pam_nss = Before { nsswitch_sss: vec!["netgroup".into()], pam_profiles: vec!["unix".into(), "mkhomedir".into()] };
        assert_eq!(before, BeforeJoin { pam_nss: pam_nss.clone(), sssd_was_enabled: true, keytab_existed: true, ..Default::default() });
        assert_eq!(sys.read_string_opt(PENDING_BEFORE).unwrap().unwrap(), migrated.trim_end());
        // Round trip: the format-2 file reads as written, measured no more.
        fake.respond("systemctl is-enabled", 1, "");
        sys.remove_file("/etc/krb5.keytab").unwrap();
        assert_eq!(before_first_attempt(&sys, Family::Debian).unwrap(), before);
        assert_eq!(sys.read_string_opt(PENDING_BEFORE).unwrap().unwrap(), migrated.trim_end());

        // The older lgp's failed attempt wrote its join record: its values, as that lgp's retry took them.
        sys.write_file(PENDING_BEFORE, format1, 0o600).unwrap();
        sys.write_file("/etc/krb5.keytab", b"computer account key", 0o600).unwrap();
        let mut st = State::default();
        st.cse_set(OWNER, &JoinState { keytab_existed: false, sssd_was_enabled: true, ..Default::default() });
        let before = before_first_attempt(&sys, Family::Debian).unwrap();
        assert_eq!(before, BeforeJoin { pam_nss: pam_nss.clone(), sssd_was_enabled: false, keytab_existed: true, ..Default::default() });
        let js = record_before_join(&st, before).unwrap();
        assert_eq!((js.sssd_was_enabled, js.keytab_existed, js.before), (true, false, Some(pam_nss)));
    }

    /// iface-state-version AC4: join-before.json is versioned like state.json: the
    /// alphas' file (no format) reads, a new one is written as format 2, and a
    /// newer format or a damaged file stops the join instead of being measured again.
    #[test]
    fn state_version_ac4_join_before_is_versioned() {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file("/etc/nsswitch.conf", b"passwd: files sss\ngroup: files\n", 0o644).unwrap();
        own_sssd_conf(&sys);
        let alpha = br#"{"nsswitch_sss":[],"pam_profiles":["unix"]}"#;
        sys.write_file(PENDING_BEFORE, alpha, 0o600).unwrap();
        let pam_nss = Before { nsswitch_sss: vec![], pam_profiles: vec!["unix".into()] };
        // The fake's `systemctl is-enabled` succeeds; no keytab.
        assert_eq!(
            before_first_attempt(&sys, Family::Debian).unwrap(),
            BeforeJoin { pam_nss, sssd_was_enabled: true, keytab_existed: false, ..Default::default() }
        );

        sys.remove_file(PENDING_BEFORE).unwrap();
        let first = before_first_attempt(&sys, Family::Debian).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&sys.read_opt(PENDING_BEFORE).unwrap().unwrap()).unwrap();
        assert_eq!(written["format"], 2, "{written}");
        assert_eq!(before_first_attempt(&sys, Family::Debian).unwrap(), first);

        // A format-2 file without a field, or with a null one, is damaged, not
        // a format 1 to measure again.
        let missing = r#"{"format":2,"nsswitch_sss":[],"pam_profiles":[]}"#;
        let null = r#"{"format":2,"nsswitch_sss":[],"pam_profiles":[],"sssd_was_enabled":null,"keytab_existed":false}"#;
        for (text, says) in [(r#"{"format":3,"nsswitch_sss":[]}"#, "format 3"), ("{", "corrupt"), (missing, "sssd_was_enabled"), (null, "corrupt")] {
            sys.write_file(PENDING_BEFORE, text.as_bytes(), 0o600).unwrap();
            let e = format!("{:#}", before_first_attempt(&sys, Family::Debian).unwrap_err());
            assert!(e.contains(says) && e.contains(PENDING_BEFORE), "{e}");
            assert_eq!(sys.read_opt(PENDING_BEFORE).unwrap().unwrap(), text.as_bytes());
        }
    }

    /// iface-state-version AC1: join's record in the alpha's state.json reads.
    #[test]
    fn state_version_ac1_join_reads_its_alpha8_record() {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(STATE_FILE, include_bytes!("../tests/fixtures/state/alpha8-state.json"), 0o600).unwrap();
        let js = readable_record(&sys).unwrap();
        assert_eq!(js.pam, "debian");
        assert_eq!(js.before.unwrap().pam_profiles, ["unix"]);
        assert_eq!(js.hosts.unwrap().written, "127.0.1.1\tlinux01.corp.example.com linux01");
    }

    /// iface-state-version AC2: `lgp leave` and `lgp join` on a state of a newer
    /// format stop before they change anything, naming both formats, and leave
    /// the file byte for byte as it was; so do they on a join record that does
    /// not read.
    #[test]
    fn state_version_ac2_leave_and_join_refuse_a_newer_state() {
        let (_d, sys, fake) = testing::sys();
        joined_with_policy_state(&sys);
        let current = sys.read_opt(STATE_FILE).unwrap().unwrap();
        let newer = String::from_utf8(current).unwrap().replacen("\"format\": 1", "\"format\": 2", 1);
        sys.write_file(STATE_FILE, newer.as_bytes(), 0o600).unwrap();
        for args in [&REVERT, &KEEP_POLICY] {
            let e = format!("{:#}", leave(&sys, args, &mut std::io::sink()).unwrap_err());
            assert!(e.contains("format 2") && e.contains("up to 1"), "{e}");
            assert_eq!(sys.read_opt(STATE_FILE).unwrap().unwrap(), newer.as_bytes());
        }
        assert!(fake.commands().is_empty(), "leave ran {:?}", fake.commands());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), "joined\n");

        // Not joined (a state kept by `leave --keep-policy`): join stops too.
        sys.remove_file(crate::config::CONFIG_PATH).unwrap();
        let e = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert!(e.contains("format 2"), "{e}");
        assert_eq!(sys.read_opt(STATE_FILE).unwrap().unwrap(), newer.as_bytes());
        assert!(!sys.exists(PENDING_BEFORE));

        // Join's own record unreadable: leave stops before anything too.
        joined(&sys, &JoinState::default());
        let mut st = State::load(&sys).unwrap();
        st.cse.insert(OWNER.into(), serde_json::json!({"pam": ["a", "newer", "shape"]}));
        st.save(&sys).unwrap();
        let saved = sys.read_opt(STATE_FILE).unwrap().unwrap();
        let e = format!("{:#}", leave(&sys, &REVERT, &mut std::io::sink()).unwrap_err());
        assert!(e.contains("\"join\""), "{e}");
        assert_eq!(sys.read_opt(STATE_FILE).unwrap().unwrap(), saved);
        assert!(fake.commands().is_empty(), "leave ran {:?}", fake.commands());
    }

    /// iface-state-version: a drive record that does not read ends `lgp leave`
    /// before it stops the service or disconnects any user's drive, with the
    /// state as it was.
    #[test]
    fn state_version_leave_reads_drive_records_before_it_stops_anything() {
        let (_d, sys, fake) = testing::sys();
        joined_with_policy_state(&sys);
        let mut st = State::load(&sys).unwrap();
        st.cse.insert("gpp-drives:adoe".into(), serde_json::json!({"items": {"{G}/{D}": {"a newer": "shape"}}}));
        st.save(&sys).unwrap();
        let drives = r#"{"user":"jdoe","uid":1500,"mounts":{"/media/jdoe/H":{"device":"//fs01/home/jdoe","session":"3"}}}"#;
        sys.write_file("/run/lgp/drives/jdoe.json", drives.as_bytes(), 0o600).unwrap();
        let saved = sys.read_opt(STATE_FILE).unwrap().unwrap();
        let e = format!("{:#}", leave(&sys, &REVERT, &mut std::io::sink()).unwrap_err());
        assert!(e.contains("\"gpp-drives:adoe\""), "{e}");
        assert!(fake.commands().is_empty(), "leave ran {:?}", fake.commands());
        assert!(sys.exists("/run/lgp/drives/jdoe.json"));
        assert_eq!(sys.read_opt(STATE_FILE).unwrap().unwrap(), saved);
    }

    /// iface-state-version: a record its extension could not read is not reverted,
    /// whatever it holds (here only a number, which `holds_records` passes over):
    /// leave keeps the state with it, and lgp.toml, and names it.
    #[test]
    fn state_version_leave_keeps_a_record_its_extension_could_not_read() {
        let (_d, sys, _fake) = testing::sys();
        joined_with_policy_state(&sys);
        let mut st = State::load(&sys).unwrap();
        let unread = serde_json::json!({"restart_pending": 1});
        assert!(!state::holds_records(&unread));
        st.cse.insert("journald".into(), unread.clone());
        st.save(&sys).unwrap();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(sys.exists(STATE_FILE), "leave deleted the state with a record it could not read");
        assert!(sys.exists(crate::config::CONFIG_PATH));
        assert_eq!(State::load(&sys).unwrap().cse["journald"], unread);
        let left = leftovers(&State::load(&sys).unwrap(), &BTreeSet::from(["journald".to_owned()]));
        assert!(left.iter().any(|l| l.starts_with("journald (its record could not be read")), "{left:?}");
    }

    #[test]
    fn refresh_join_files_upgrades_an_older_join() {
        let (_d, sys, fake) = testing::sys();
        assert!(refresh_join_files(&sys).unwrap().is_empty(), "not joined: nothing to do");
        joined(&sys, &JoinState { pam: "debian".into(), ..Default::default() });
        // An alpha.2 join: no pam_env file, a profile without pam_env.
        let _ = std::fs::remove_file(sys.path(PAM_ENV_FILE));
        sys.write_file(units::DEBIAN_PAM_PROFILE_PATH, b"Name: Linux Group Policy\nSession:\n\toptional pam_exec.so quiet /usr/sbin/lgp pam\n", 0o644).unwrap();
        let changed = refresh_join_files(&sys).unwrap();
        assert_eq!(changed.len(), 2, "{changed:?}");
        assert!(sys.exists(PAM_ENV_FILE));
        assert_eq!(std::fs::read_to_string(sys.path(units::DEBIAN_PAM_PROFILE_PATH)).unwrap(), units::DEBIAN_PAM_PROFILE);
        assert!(fake.ran("pam-auth-update --package"));
        assert!(refresh_join_files(&sys).unwrap().is_empty(), "a second start changes nothing");
    }

    /// /etc/hosts of an Ubuntu cloud image named lgp-ubu24.
    const CLOUD_HOSTS: &str = "127.0.0.1 localhost\n127.0.1.1 lgp-ubu24 lgp-ubu24\n\n::1 ip6-localhost ip6-loopback\n";
    const JOINED_FQDN: &str = "lgp-ubu24.corp.example.com";

    /// BUG-12 AC1, AC2, AC5: join makes a short host name resolve to the joined FQDN on the
    /// host's own /etc/hosts line, and records the line; a host name that is an
    /// FQDN already changes nothing. sshd's acceptor check is never touched.
    #[test]
    fn join_makes_a_short_host_name_resolve_to_the_fqdn() {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        assert_eq!(resolve_to_fqdn(&sys, "lgp-ubu24.corp.example.com", JOINED_FQDN, &mut std::io::sink(), |_| Ok(())), None);
        assert_eq!(resolve_to_fqdn(&sys, "", JOINED_FQDN, &mut std::io::sink(), |_| Ok(())), None);
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
        let edit = resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |_| Ok(())).unwrap();
        assert_eq!(edit.original, "127.0.1.1 lgp-ubu24 lgp-ubu24");
        assert_eq!(
            std::fs::read_to_string(sys.path(HOSTS)).unwrap(),
            "127.0.0.1 localhost\n127.0.1.1 lgp-ubu24.corp.example.com lgp-ubu24 lgp-ubu24\n\n::1 ip6-localhost ip6-loopback\n"
        );
        let mut st = State::default();
        st.cse_set(OWNER, &JoinState { hosts: Some(edit.clone()), ..Default::default() });
        assert_eq!(st.cse_get::<JoinState>(OWNER).unwrap().hosts, Some(edit));
        let written: Vec<String> =
            walk(sys.path("/")).into_iter().filter(|p| std::fs::read_to_string(p).is_ok_and(|t| t.contains("GSSAPIStrictAcceptorCheck"))).collect();
        assert!(written.is_empty(), "{written:?}");
    }

    /// REV-watch-fixes-1: the edit is recorded while /etc/hosts is still the
    /// computer's own, and an edit whose record cannot be saved is not made.
    #[test]
    fn the_hosts_edit_is_recorded_before_the_line_is_written() {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        let mut seen = None;
        let edit = resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |e| {
            seen = Some((e.clone(), std::fs::read_to_string(sys.path(HOSTS)).unwrap()));
            Ok(())
        });
        assert_eq!(seen, Some((edit.unwrap(), CLOUD_HOSTS.to_owned())));

        let (_d, sys, _fake) = testing::sys();
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        assert_eq!(resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |_| bail!("no space left on device")), None);
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    }

    fn walk(dir: std::path::PathBuf) -> Vec<String> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                out.extend(walk(e.path()));
            } else {
                out.push(e.path().display().to_string());
            }
        }
        out
    }

    /// BUG-12 AC3: leave puts the line back byte for byte, with or without
    /// --keep-policy; a line other than the one join wrote belongs to its
    /// author (cloud-init, the admin): kept, and leave goes on.
    #[test]
    fn leave_puts_the_hosts_line_back_exactly() {
        for args in [&REVERT, &KEEP_POLICY] {
            let (_d, sys, _fake) = testing::sys();
            sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
            let edit = resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |_| Ok(()));
            joined(&sys, &JoinState { pam: "manual".into(), hosts: edit, ..Default::default() });
            leave(&sys, args, &mut std::io::sink()).unwrap();
            assert_eq!(std::fs::read(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS.as_bytes());
        }
        // cloud-init wrote the file again, with a line of its own.
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        let edit = resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |_| Ok(()));
        let theirs = "127.0.1.1 lgp-ubu24.other.example lgp-ubu24\n";
        sys.write_file(HOSTS, theirs.as_bytes(), 0o644).unwrap();
        joined(&sys, &JoinState { pam: "manual".into(), hosts: edit, ..Default::default() });
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), theirs);
        assert!(Config::load(&sys).unwrap().is_none(), "leave finished");
    }

    /// A cloud VM named lgp-ubu24 with the tools join needs; `adcli info` finds dc1.
    pub(super) fn joinable() -> (tempfile::TempDir, Sys, testing::FakeRunner) {
        let (d, sys, fake) = testing::sys();
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
        for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"] {
            install(&sys, program);
        }
        fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
        (d, sys, fake)
    }

    pub(super) fn join_args() -> JoinArgs {
        JoinArgs {
            domain: "corp.example.com".into(),
            user: "Administrator".into(),
            ou: None,
            computer_name: None,
            dc: None,
            password_stdin: true,
            no_install: true,
            fully_qualified_names: false,
        }
    }

    /// Standard output whose reader has gone away: every write fails as on a
    /// closed pipe. Counts the writes tried.
    struct ReaderGone(usize);

    impl Write for ReaderGone {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0 += 1;
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    /// join-leave-epipe: a closed pipe on stdout (`lgp join ... | head`, or
    /// `ssh host sudo lgp join ...` without a terminal) must not stop a join or
    /// leave part way. With every write failing, both keep
    /// printing, run to their last step and succeed.
    #[test]
    fn join_and_leave_run_to_the_end_when_stdout_is_gone() {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        own_sssd_conf(&sys);
        let mut gone = ReaderGone(0);
        join(&sys, &join_args(), &mut gone).unwrap();
        assert!(gone.0 > 5, "join stopped printing after {} writes", gone.0);
        assert!(fake.ran("systemctl start lgp.service"), "join stopped before its last step: {:?}", fake.commands());
        assert!(Config::load(&sys).unwrap().is_some(), "join did not save lgp.toml");

        let mut gone = ReaderGone(0);
        leave(&sys, &REVERT, &mut gone).unwrap();
        assert!(gone.0 >= 5, "leave stopped printing after {} writes", gone.0);
        // SSSD was set up and enabled before join (the fake's `systemctl is-enabled`): leave's last command restarts it.
        assert_eq!(fake.commands().last().map(String::as_str), Some("systemctl restart sssd"), "leave stopped before its last step");
        assert!(Config::load(&sys).unwrap().is_none(), "leave kept lgp.toml");
    }

    /// Join's and leave's progress goes to the writer they are given (main passes
    /// `exit::Stdout`), not to the process's standard output.
    #[test]
    fn join_and_leave_print_their_progress_on_the_writer_given() {
        let (_d, sys, _fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        let mut out = Vec::new();
        join(&sys, &join_args(), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("Joining ") && text.contains("\n==> Finding a domain controller\n"), "{text}");
        assert!(text.contains("\nJoined corp.example.com as LGP-UBU24$.\n"), "{text}");

        let mut out = Vec::new();
        leave(&sys, &REVERT, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("==> Reverting Group Policy settings\n"), "{text}");
        assert!(text.ends_with("Left corp.example.com. /usr/sbin/lgp was kept so the computer can join again.\n"), "{text}");
    }

    /// Join fails after it has written its files and /etc/hosts (/usr/sbin/lgp is
    /// a directory, so the binary cannot be installed); the admin removes the
    /// directory and joins again, then leaves. Returns /etc/hosts as the failed
    /// attempt left it.
    fn failed_join_then_retry_then_leave(sys: &Sys) -> String {
        let args = join_args();
        std::fs::create_dir_all(sys.path(INSTALLED_BINARY)).unwrap();
        let err = format!("{:#}", join(sys, &args, &mut std::io::sink()).unwrap_err());
        assert!(err.contains("cannot install /usr/sbin/lgp") && err.contains("Is a directory"), "{err}");
        let hosts_after_failure = std::fs::read_to_string(sys.path(HOSTS)).unwrap();
        std::fs::remove_dir(sys.path(INSTALLED_BINARY)).unwrap();
        join(sys, &args, &mut std::io::sink()).unwrap();
        leave(sys, &REVERT, &mut std::io::sink()).unwrap();
        hosts_after_failure
    }

    /// REV-watch-fixes-1: the failed attempt's /etc/hosts edit is recorded, the
    /// retry keeps that record, and leave puts the line back byte for byte.
    #[test]
    fn probe_rev_watch_fixes_1_failed_join_then_retry_then_leave_restores_hosts() {
        let (_d, sys, _fake) = joinable();
        let after_failure = failed_join_then_retry_then_leave(&sys);
        assert!(after_failure.contains(&format!("127.0.1.1 {JOINED_FQDN} lgp-ubu24 lgp-ubu24\n")), "the failed join edited the line: {after_failure:?}");
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS, "leave gives back /etc/hosts as before the first attempt");
    }

    /// REV-watch-fixes-1: the same for the files join manages: the retry keeps
    /// the failed attempt's backups, so leave restores the computer's own
    /// /etc/krb5.conf and removes the sssd.conf join created, not join's copies.
    #[test]
    fn a_failed_join_then_retry_then_leave_restores_krb5_conf() {
        let (_d, sys, _fake) = joinable();
        sys.write_file("/etc/krb5.conf", b"# the computer's own\n", 0o644).unwrap();
        failed_join_then_retry_then_leave(&sys);
        assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), "# the computer's own\n");
        assert!(!sys.exists("/etc/sssd/sssd.conf"), "join created sssd.conf; leave must remove it");
    }

    /// REV-watch-fixes-1: an earlier attempt's record of a line that is not as it
    /// wrote it (it failed before the write, or cloud-init wrote the file again)
    /// gives way to the edit this attempt makes.
    #[test]
    fn a_retry_records_the_line_it_edits_itself() {
        let (_d, sys, _fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        let stale = hosts::HostsEdit { original: "127.0.1.1 lgp-ubu24".into(), written: "127.0.1.1 lgp-ubu24.old.example lgp-ubu24".into() };
        let mut st = State::default();
        st.cse_set(OWNER, &JoinState { hosts: Some(stale), ..Default::default() });
        st.save(&sys).unwrap();
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        assert_eq!(js.hosts.map(|e| e.original).as_deref(), Some("127.0.1.1 lgp-ubu24 lgp-ubu24"));
    }

    /// A computer with neither a keytab nor SSSD enabled before join: adcli
    /// writes the computer account's key, and `systemctl enable sssd` enables it.
    fn join_changes_keytab_and_sssd(sys: &Sys, fake: &testing::FakeRunner) {
        let keytab = sys.path("/etc/krb5.keytab");
        fake.on_run("adcli join", move || std::fs::write(&keytab, b"computer account key").unwrap());
        fake.respond("systemctl is-enabled", 1, "");
        let f = fake.clone();
        fake.on_run("systemctl enable sssd", move || f.respond("systemctl is-enabled", 0, ""));
    }

    /// join-retry-record: the failed attempt wrote the keytab and enabled SSSD;
    /// the retry must not take them for the computer's own, or leave would keep
    /// the computer account's key and SSSD running.
    #[test]
    fn a_retry_after_a_join_failed_past_sssd_then_leave_removes_the_keytab_and_disables_sssd() {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        join_changes_keytab_and_sssd(&sys, &fake);
        fake.respond("systemctl restart sssd", 1, "");
        let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert!(err.contains("systemctl restart sssd"), "{err}");
        assert!(sys.exists("/etc/krb5.keytab") && fake.ran("systemctl enable sssd"), "the failed attempt got past both");
        fake.respond("systemctl restart sssd", 0, "");
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        assert_eq!((js.keytab_existed, js.sssd_was_enabled), (false, false));
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(!sys.exists("/etc/krb5.keytab"), "leave kept the computer account's key");
        assert!(fake.ran("systemctl disable --now sssd"), "{:?}", fake.commands());
    }

    /// join-retry-record: an attempt that fails after adcli but before join's
    /// first file (here /etc/krb5.conf cannot be backed up) has its record on
    /// disk already, so the retry keeps keytab_existed=false.
    #[test]
    fn a_join_that_failed_before_writing_its_files_has_recorded_the_keytab() {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        join_changes_keytab_and_sssd(&sys, &fake);
        std::fs::create_dir_all(sys.path("/etc/krb5.conf")).unwrap();
        let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert!(err.contains("/etc/krb5.conf is not a regular file"), "{err}");
        assert!(sys.exists("/etc/krb5.keytab"), "adcli wrote the keytab");
        let st = State::load(&sys).unwrap();
        assert!(st.cse.contains_key(OWNER), "the failed attempt left no record: {:?}", st.cse);
        assert!(!st.cse_get::<JoinState>(OWNER).unwrap().keytab_existed);
        std::fs::remove_dir(sys.path("/etc/krb5.conf")).unwrap();
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        assert!(!js.keytab_existed, "the retry took the failed attempt's keytab for the computer's own");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(!sys.exists("/etc/krb5.keytab"), "leave kept the computer account's key");
    }

    const ARCH_PAM: [(&str, &str); 6] = [
        ("system-login", include_str!("../tests/fixtures/pam/arch/system-login")),
        ("system-auth", include_str!("../tests/fixtures/pam/arch/system-auth")),
        ("system-local-login", include_str!("../tests/fixtures/pam/arch/system-local-login")),
        ("system-remote-login", include_str!("../tests/fixtures/pam/arch/system-remote-login")),
        ("login", include_str!("../tests/fixtures/pam/arch/login")),
        ("sshd", include_str!("../tests/fixtures/pam/arch/sshd")),
    ];

    /// A joinable Arch computer with Arch's stock /etc/pam.d.
    fn joinable_arch() -> (tempfile::TempDir, Sys, testing::FakeRunner) {
        let (d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        sys.write_file("/etc/os-release", b"NAME=\"Arch Linux\"\nID=arch\n", 0o644).unwrap();
        for (name, text) in ARCH_PAM {
            sys.write_file(format!("/etc/pam.d/{name}"), text.as_bytes(), 0o644).unwrap();
        }
        (d, sys, fake)
    }

    /// /etc/pam.d's files with their text (or link target), sorted.
    fn pam_d(sys: &Sys) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = std::fs::read_dir(sys.path("/etc/pam.d"))
            .unwrap()
            .flatten()
            .map(|e| {
                let what = std::fs::read_link(e.path()).map(|t| format!("-> {}", t.display())).or_else(|_| std::fs::read_to_string(e.path())).unwrap();
                (e.file_name().to_string_lossy().into_owned(), what)
            })
            .collect();
        out.sort();
        out
    }

    fn pam_files(sys: &Sys) -> Vec<String> {
        State::load(sys).unwrap().cse_get::<JoinState>(OWNER).unwrap().pam_files.into_iter().map(|e| e.path).collect()
    }

    /// AC1 (Arch, join and leave): join adds lgp's lines to system-login and
    /// system-auth and records both; the daemon's start puts back lines that went
    /// missing and saves a record that was lost, under the refresh lock; leave puts
    /// /etc/pam.d back byte for byte.
    #[test]
    fn arch_join_refresh_and_leave_edit_pam_through_the_record() {
        let (_d, sys, _fake) = joinable_arch();
        let stock = pam_d(&sys);
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        assert_eq!(pam_files(&sys), ["/etc/pam.d/system-login", "/etc/pam.d/system-auth"]);
        let joined = pam_d(&sys);
        assert_ne!(joined, stock);
        assert!(refresh_join_files(&sys).unwrap().is_empty(), "a start right after join changes nothing");

        // The admin's package update wrote system-login back: the next start puts lgp's lines back.
        sys.write_file("/etc/pam.d/system-login", ARCH_PAM[0].1.as_bytes(), 0o644).unwrap();
        assert_eq!(refresh_join_files(&sys).unwrap(), ["put lgp's lines back in /etc/pam.d/system-login"]);
        assert_eq!(pam_d(&sys), joined);

        // A record without the files (lost): found again and saved, nothing written.
        let mut st = State::load(&sys).unwrap();
        let mut js: JoinState = st.cse_get(OWNER).unwrap();
        js.pam_files.clear();
        st.cse_set(OWNER, &js);
        st.save(&sys).unwrap();
        assert!(refresh_join_files(&sys).unwrap().is_empty());
        assert_eq!(pam_files(&sys), ["/etc/pam.d/system-login", "/etc/pam.d/system-auth"]);

        // The daemon's start waits for the refresh lock (a leave holds it while it reverts).
        let lock = crate::engine::lock(&sys).unwrap();
        std::thread::scope(|s| {
            let start = s.spawn(|| refresh_join_files(&sys).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert!(!start.is_finished(), "refresh_join_files ran without the refresh lock");
            drop(lock);
            assert!(start.join().unwrap().is_empty());
        });

        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(pam_d(&sys), stock, "byte for byte");
    }

    /// AC1: a join that fails while writing lgp's PAM lines (system-auth cannot be
    /// written, after system-login was) has recorded both files and lgp.toml before
    /// the first write, so leave runs and takes out what was written.
    #[test]
    fn a_join_that_failed_writing_pam_can_be_left() {
        let (_d, sys, _fake) = joinable_arch();
        let stock = pam_d(&sys);
        // write_atomic's temporary file: a directory there makes system-auth's write fail.
        std::fs::create_dir_all(sys.path("/etc/pam.d/.system-auth.lgp-tmp")).unwrap();
        let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert!(err.contains(".system-auth.lgp-tmp"), "{err}");
        assert_eq!(pam_files(&sys), ["/etc/pam.d/system-login", "/etc/pam.d/system-auth"], "recorded before the first write");
        assert!(std::fs::read_to_string(sys.path("/etc/pam.d/system-login")).unwrap().contains("/usr/sbin/lgp pam"));
        std::fs::remove_dir(sys.path("/etc/pam.d/.system-auth.lgp-tmp")).unwrap();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(pam_d(&sys), stock);
    }

    /// AC1: a join that fails before its PAM step (SSSD does not restart) leaves PAM
    /// as it was, so no leave is needed; the retry adds the lines and leave takes
    /// them out.
    #[test]
    fn a_join_that_failed_restarting_sssd_leaves_pam_alone() {
        let (_d, sys, fake) = joinable_arch();
        let stock = pam_d(&sys);
        fake.respond("systemctl restart sssd", 1, "");
        assert!(join(&sys, &join_args(), &mut std::io::sink()).is_err());
        assert_eq!(pam_d(&sys), stock);
        assert!(Config::load(&sys).unwrap().is_none());
        fake.respond("systemctl restart sssd", 0, "");
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        assert_ne!(pam_d(&sys), stock);
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(pam_d(&sys), stock);
    }

    /// AC1 (Tumbleweed, join and leave): pam-config adds SSSD, lgp writes /etc/pam.d
    /// copies of the vendor's logon services with its lines; leave deletes the copies
    /// and turns off what pam-config turned on. A pam-config that fails fails the join
    /// before lgp writes anything.
    #[test]
    fn suse_join_and_leave_edit_pam_through_the_record() {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        install(&sys, "pam-config");
        sys.write_file("/etc/os-release", b"NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n", 0o644).unwrap();
        for name in ["login", "remote", "sshd", "su"] {
            let text = std::fs::read_to_string(format!("{}/tests/fixtures/pam/suse/tumbleweed/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            sys.write_file(format!("/usr/lib/pam.d/{name}"), text.as_bytes(), 0o644).unwrap();
        }
        sys.write_file("/etc/pam.d/common-session-pc", include_bytes!("../tests/fixtures/pam/suse/tumbleweed/common-session"), 0o644).unwrap();
        std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
        let stock = pam_d(&sys);

        fake.respond("pam-config", 1, "common-session is no symlink to common-session-pc");
        let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert!(err.contains("pam-config could not add SSSD to PAM"), "{err}");
        assert_eq!(pam_d(&sys), stock);

        fake.respond("pam-config", 0, "");
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        assert!(fake.ran("pam-config -a --sss --mkhomedir"));
        assert_eq!(pam_files(&sys), ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"]);
        assert!(std::fs::read_to_string(sys.path("/etc/pam.d/sshd")).unwrap().contains("/usr/sbin/lgp pam"));
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(fake.ran("pam-config -d --sss --mkhomedir"), "{:?}", fake.commands());
        assert_eq!(pam_d(&sys), stock, "the copies are gone");
    }

    /// join-retry-record control: a keytab and SSSD the computer had before the
    /// first attempt are its own, through a failed attempt, a retry and leave.
    #[test]
    fn a_keytab_and_sssd_from_before_the_first_attempt_stay_after_a_retry_and_leave() {
        let (_d, sys, fake) = joinable();
        sys.write_file("/etc/krb5.keytab", b"the admin's keytab", 0o600).unwrap();
        own_sssd_conf(&sys);
        fake.respond("systemctl is-enabled", 0, "");
        failed_join_then_retry_then_leave(&sys);
        assert!(sys.exists("/etc/krb5.keytab"), "leave removed a keytab the computer had before join");
        assert!(!fake.ran("systemctl disable --now sssd"), "{:?}", fake.commands());
    }

    pub(super) const ROCKY: &str = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n";
    pub(super) const OTHER_DOMAIN_CACHE: &str = "/var/lib/sss/db/cache_other.test.ldb";

    /// The commands join and leave ran, and those of leave alone.
    pub(super) struct Ran {
        pub(super) all: Vec<String>,
        pub(super) leave: Vec<String>,
    }

    /// REV-join-retry-1 (issue #82): `lgp join` on `os_release` installs the
    /// packages (with `installer`), SSSD enabled before or not (`sssd_before`),
    /// with the files `setup` writes; with `install_enables_sssd` the install
    /// enables SSSD, as sssd-common's postinst does on Debian and Ubuntu. The
    /// first `adcli join` fails after writing the keytab, `before_retry` runs,
    /// the retry succeeds, then leave. SSSD has a cache of another domain.
    /// Returns join's record as leave found it.
    pub(super) fn install_failed_join_retry_leave(
        os_release: &str,
        installer: &str,
        sssd_before: bool,
        setup: impl Fn(&Sys),
        install_enables_sssd: bool,
        before_retry: impl Fn(&Sys),
    ) -> (tempfile::TempDir, Sys, Ran, JoinState) {
        let (d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        install(&sys, "authselect");
        sys.write_file("/etc/os-release", os_release.as_bytes(), 0o644).unwrap();
        sys.write_file(OTHER_DOMAIN_CACHE, b"", 0o600).unwrap();
        setup(&sys);
        fake.respond("systemctl is-enabled", if sssd_before { 0 } else { 1 }, "");
        if install_enables_sssd {
            let f = fake.clone();
            fake.on_run(installer, move || f.respond("systemctl is-enabled", 0, ""));
        }
        let keytab = sys.path("/etc/krb5.keytab");
        fake.on_run("adcli join", move || std::fs::write(&keytab, b"computer account key").unwrap());
        fake.respond("adcli join", 1, "! Couldn't set password for computer account");
        let args = JoinArgs { no_install: false, ..join_args() };
        let err = format!("{:#}", join(&sys, &args, &mut std::io::sink()).unwrap_err());
        assert!(err.contains("adcli could not join the domain"), "{err}");
        before_retry(&sys);
        fake.respond("adcli join", 0, "");
        join(&sys, &args, &mut std::io::sink()).unwrap();
        assert_eq!(fake.commands().iter().filter(|c| c.starts_with(installer)).count(), 2, "{:?}", fake.commands());
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        let joined = fake.commands().len();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        let left = fake.commands().split_off(joined);
        (d, sys, Ran { all: fake.commands(), leave: left }, js)
    }

    /// REV-join-retry-1 (issue #82), the reviewer's probe: on Ubuntu without
    /// SSSD, the package install enables it; join records SSSD as not the
    /// computer's own through the failed attempt and the retry, and leave
    /// disables it, clears every domain's cache and removes the keytab.
    #[test]
    fn ubuntu_join_does_not_take_the_sssd_its_install_enabled_for_the_computers_own() {
        let (_d, sys, ran, js) = install_failed_join_retry_leave(UBUNTU, "apt-get install", false, |_| (), true, |_| ());
        assert_sssd_and_keytab_not_the_computers_own(&sys, &ran, &js);
    }

    /// REV-join-retry-1 review probe: the same with join-before.json removed
    /// after the failed attempt (its "corrupt" error says to): the retry measures
    /// SSSD and the keytab after the failed attempt, and the failed attempt's
    /// join record must still win.
    #[test]
    fn a_retry_without_join_before_keeps_the_failed_attempts_record_of_sssd_and_the_keytab() {
        let (_d, sys, ran, js) =
            install_failed_join_retry_leave(UBUNTU, "apt-get install", false, |_| (), true, |sys| sys.remove_file(PENDING_BEFORE).unwrap());
        assert_sssd_and_keytab_not_the_computers_own(&sys, &ran, &js);
    }

    fn assert_sssd_and_keytab_not_the_computers_own(sys: &Sys, ran: &Ran, js: &JoinState) {
        assert_eq!((js.sssd_was_enabled, js.keytab_existed), (false, false));
        assert!(ran.leave.iter().any(|c| c == "systemctl disable --now sssd"), "{:?}", ran.leave);
        assert!(!ran.leave.iter().any(|c| c == "systemctl restart sssd"), "{:?}", ran.leave);
        assert!(!sys.exists(OTHER_DOMAIN_CACHE), "leave kept another domain's cache of an SSSD the computer did not use");
        assert!(!sys.exists("/etc/krb5.keytab"), "leave kept the keytab the failed attempt wrote");
    }

    /// The computer's own SSSD configuration (REV-join-sssd-1: SSSD is the
    /// computer's own only with one).
    pub(super) fn own_sssd_conf(sys: &Sys) {
        sys.write_file("/etc/sssd/sssd.conf", b"[sssd]\ndomains = other.test\n", 0o600).unwrap();
    }

    /// REV-join-retry-1 control: on Ubuntu with SSSD set up and enabled before
    /// the join, leave restarts it and keeps the other domains' caches, as before.
    #[test]
    fn ubuntu_join_keeps_an_sssd_enabled_before_it() {
        let (_d, sys, ran, js) = install_failed_join_retry_leave(UBUNTU, "apt-get install", true, own_sssd_conf, true, |_| ());
        assert!(js.sssd_was_enabled && !js.keytab_existed, "{js:?}");
        assert!(!ran.leave.iter().any(|c| c == "systemctl disable --now sssd"), "{:?}", ran.leave);
        assert_eq!(ran.leave.last().map(String::as_str), Some("systemctl restart sssd"));
        assert!(sys.exists(OTHER_DOMAIN_CACHE), "leave removed another domain's cache");
    }

    /// REV-join-retry-1: on Rocky the sssd packages do not enable the service
    /// on install; the dnf path is unchanged and leave disables SSSD.
    #[test]
    fn rocky_join_installs_with_dnf_and_leave_disables_sssd() {
        let (_d, sys, ran, js) = install_failed_join_retry_leave(ROCKY, "dnf install", false, |_| (), false, |_| ());
        assert_eq!((js.sssd_was_enabled, js.keytab_existed), (false, false));
        let dnf = format!("dnf install -y -q {}", required_packages(Family::RedHat).join(" "));
        assert_eq!(ran.all.iter().filter(|c| **c == dnf).count(), 2, "{:?}", ran.all);
        assert!(ran.leave.iter().any(|c| c == "systemctl disable --now sssd"), "{:?}", ran.leave);
        assert!(!sys.exists(OTHER_DOMAIN_CACHE));
    }

    /// BUG-12 AC4: a leave that must run again (policy left to revert) has put the
    /// line back already and does not try it again.
    #[test]
    fn a_leave_run_again_puts_the_hosts_line_back_once() {
        let (_d, sys, _fake) = testing::sys();
        joined_with_policy_state(&sys);
        sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
        let mut st = State::load(&sys).unwrap();
        let hosts = resolve_to_fqdn(&sys, "lgp-ubu24", JOINED_FQDN, &mut std::io::sink(), |_| Ok(()));
        st.cse_set(OWNER, &JoinState { pam: "manual".into(), hosts, ..Default::default() });
        st.files.insert("/etc/retired.conf".into(), state::ManagedFile { owner: "retired".into(), backup: None, link: None });
        st.save(&sys).unwrap();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(Config::load(&sys).unwrap().is_some(), "leave must run again");
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        assert_eq!((js.pam.as_str(), js.hosts), ("manual", None));
    }

    #[test]
    fn leave_keeps_local_group_policy() {
        let (_d, sys, _fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        sys.write_file("/etc/lgp/local/Machine/Registry.pol", b"PReg", 0o644).unwrap();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(Config::load(&sys).unwrap().is_none());
        assert!(sys.exists("/etc/lgp/local/Machine/Registry.pol"));
    }

    /// Something the revert could not undo: a file or a CSE record no CSE of this
    /// version releases (standing in for a failed `apt-get remove`, a busy file...).
    fn leave_twice_with_something_left(stray: impl Fn(&mut State), fixed: impl Fn(&mut State)) {
        let (_d, sys, _fake) = testing::sys();
        joined_with_policy_state(&sys);
        let mut st = State::load(&sys).unwrap();
        stray(&mut st);
        st.save(&sys).unwrap();

        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        // Everything needed to try again is still there.
        let st = State::load(&sys).unwrap();
        assert!(sys.exists(STATE_FILE), "state.json was deleted");
        assert!(Config::load(&sys).unwrap().is_some(), "lgp.toml was deleted, so leave cannot run again");
        assert_eq!(st.cse_get::<JoinState>(OWNER).unwrap().pam, "manual", "join's record was dropped");
        assert!(st.owned_by("user-scripts:jdoe").is_empty(), "what could be reverted was reverted");
        assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), "original\n");

        // The cause is fixed; the second leave finishes.
        let mut st = State::load(&sys).unwrap();
        fixed(&mut st);
        st.save(&sys).unwrap();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(Config::load(&sys).unwrap().is_none());
        assert!(!sys.exists(STATE_DIR), "{STATE_DIR} survived the second leave");
    }

    #[test]
    fn leave_keeps_state_and_config_when_a_file_was_not_released() {
        leave_twice_with_something_left(
            |st| {
                st.files.insert("/etc/retired.conf".into(), state::ManagedFile { owner: "retired".into(), backup: None, link: None });
            },
            |st| {
                st.files.remove("/etc/retired.conf");
            },
        );
    }

    #[test]
    fn leave_keeps_state_and_config_when_a_cse_record_is_left() {
        leave_twice_with_something_left(
            |st| st.cse_set("retired", &serde_json::json!({"installed_by_lgp": ["htop"]})),
            |st| {
                st.cse.remove("retired");
            },
        );
    }

    #[test]
    fn leave_names_the_preference_items_a_safety_rail_held_back() {
        let mut st = State::default();
        st.cse_set(
            "gpp-groups",
            &serde_json::json!({"items": {
                "{G}/{1}": {"gpo": "{G}", "gpo_name": "Linux Admins", "kind": "Local user", "name": "temp1", "seq": 1,
                            "pending": "local user temp1 was not deleted: temp1 is the last member of the administrators group sudo",
                            "record": {"user": {"name": "temp1", "created": true}}},
                "{G}/{2}": {"gpo": "{G}", "gpo_name": "Linux Admins", "kind": "Local group", "name": "ops", "seq": 2, "tattoo": true, "record": {}}
            }, "next": 2}),
        );
        st.cse_set("gpp-runonce", &serde_json::json!(["{X}"]));
        st.cse_set("retired", &serde_json::json!({"installed_by_lgp": ["htop"]}));
        let left = leftovers(&st, &BTreeSet::new());
        assert_eq!(
            left,
            vec![
                "gpp-groups: Local user \"temp1\" (GPO Linux Admins): local user temp1 was not deleted: temp1 is the last member of the administrators group sudo"
                    .to_string(),
                "retired (records left to revert)".to_string(),
            ]
        );
        let w = leftovers_warning(&left);
        assert!(w.contains("last member of the administrators group sudo"), "{w}");
        assert!(w.contains("in GPMC, or on this computer") && w.contains("run `lgp leave` again") && w.contains("lgp leave --keep-policy"), "{w}");
    }

    /// parity-trusted-roots AC7: when the trust store's update tool fails during leave,
    /// the roots lgp removed may still be trusted: leave keeps the state and lgp.toml and
    /// names the command to run, also on a second leave while it still fails; a leave
    /// after it works runs it again and finishes.
    #[test]
    fn leave_keeps_the_state_when_the_trust_store_update_fails() {
        let (_d, sys, fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/os-release"), "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n").unwrap();
        let anchor = format!("{}/d2e812a002271d93eacdc530272f3d46bac11c96.crt", crate::cse::certs::DEBIAN_DIR);
        let mut st = State::load(&sys).unwrap();
        state::sync_files(&sys, &mut st, "trusted-roots", &[DesiredFile::new(&anchor, "PEM\n", 0o644)], &mut Vec::new(), None).unwrap();
        st.save(&sys).unwrap();

        fake.respond("update-ca-certificates", 1, "cannot write /etc/ssl/certs/ca-certificates.crt");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(!sys.exists(&anchor));
        assert!(sys.exists(STATE_FILE), "state.json was deleted while the bundle may still trust the root");
        assert!(Config::load(&sys).unwrap().is_some(), "lgp.toml was deleted, so leave cannot run again");
        let left = leftovers(&State::load(&sys).unwrap(), &BTreeSet::new());
        assert!(left.iter().any(|l| l.starts_with("trusted-roots: ") && l.contains("run `sudo update-ca-certificates`")), "{left:?}");

        // A second leave while the tool still fails: it runs it again, and keeps the
        // record, the state and lgp.toml, and names the command again.
        let runs = || fake.commands().iter().filter(|c| c.as_str() == "update-ca-certificates").count();
        let before = runs();
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(runs(), before + 1, "the second leave retries the update tool");
        assert!(sys.exists(STATE_FILE), "state.json was deleted on the second leave");
        assert!(Config::load(&sys).unwrap().is_some(), "lgp.toml was deleted on the second leave");
        let st = State::load(&sys).unwrap();
        assert!(crate::cse::certs::pending_update(&st.cse["trusted-roots"]).is_some(), "the record was dropped");
        let left = leftovers(&st, &BTreeSet::new());
        assert!(left.iter().any(|l| l.starts_with("trusted-roots: ") && l.contains("run `sudo update-ca-certificates`")), "{left:?}");

        fake.respond("update-ca-certificates", 0, "");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(Config::load(&sys).unwrap().is_none());
        assert!(!sys.exists(STATE_DIR));
    }

    pub(super) const UBUNTU: &str = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n";

    /// A joined computer on `os_release` where CSE `owner` manages `file`, and
    /// the files in `installed` (a service's binary) exist.
    fn joined_with_file(os_release: &str, owner: &str, file: &str, installed: &[&str]) -> (tempfile::TempDir, Sys, testing::FakeRunner) {
        let (d, sys, fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        sys.write_file("/etc/os-release", os_release.as_bytes(), 0o644).unwrap();
        for f in installed {
            sys.write_file(f, b"", 0o755).unwrap();
        }
        let mut st = State::load(&sys).unwrap();
        state::sync_files(&sys, &mut st, owner, &[DesiredFile::new(file, "# lgp\n", 0o644)], &mut Vec::new(), None).unwrap();
        st.save(&sys).unwrap();
        (d, sys, fake)
    }

    /// Issue #43: `owner`'s file `file` is removed by leave's revert, and `failing` (the
    /// command that makes the service read it again) fails. The service may keep lgp's
    /// setting, so leave keeps the state and lgp.toml and names it (`named`); a second
    /// leave runs it again; a leave after it works finishes. `installed`: files the
    /// service needs to be found.
    fn leave_retries_a_failed_reload(owner: &str, file: &str, installed: &[&str], failing: &str, named: &str) {
        let (_d, sys, fake) = joined_with_file(UBUNTU, owner, file, installed);
        let runs = || fake.commands().iter().filter(|c| c.as_str() == failing).count();
        let kept = |when: &str| {
            assert!(sys.exists(STATE_FILE), "{owner}: state.json was deleted on the {when} leave");
            assert!(Config::load(&sys).unwrap().is_some(), "{owner}: lgp.toml was deleted on the {when} leave, so leave cannot run again");
            let left = leftovers(&State::load(&sys).unwrap(), &BTreeSet::new());
            assert!(left.iter().any(|l| l.starts_with(&format!("{owner}: ")) && l.contains(named)), "{owner}: {left:?}");
        };

        fake.respond(failing, 1, "Failed to restart");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(!sys.exists(file));
        assert_eq!(runs(), 1, "{owner}: {:?}", fake.commands());
        kept("first");

        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(runs(), 2, "{owner}: the second leave did not retry `{failing}`");
        kept("second");

        fake.respond(failing, 0, "");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(runs(), 3, "{owner}: the last leave did not retry `{failing}`");
        assert!(Config::load(&sys).unwrap().is_none());
        assert!(!sys.exists(STATE_DIR), "{owner}: {STATE_DIR} survived the leave that finished");
    }

    #[test]
    fn leave_retries_a_failed_timer_rearm() {
        use crate::cse::updates::APT_UPGRADE_TIMER_DROPIN;
        let failing = "systemctl try-restart apt-daily-upgrade.timer";
        leave_retries_a_failed_reload("updates", APT_UPGRADE_TIMER_DROPIN, &[], failing, "apt-daily-upgrade.timer");
    }

    #[test]
    fn leave_retries_a_failed_time_service_restart() {
        use crate::cse::time::TIMESYNCD_DROPIN;
        let timesyncd = ["/usr/lib/systemd/systemd-timesyncd"];
        leave_retries_a_failed_reload("time", TIMESYNCD_DROPIN, &timesyncd, "systemctl try-restart systemd-timesyncd", "systemd-timesyncd");
    }

    #[test]
    fn leave_retries_a_failed_journald_restart() {
        use crate::cse::journald::JOURNALD_DROPIN;
        leave_retries_a_failed_reload("journald", JOURNALD_DROPIN, &[], "systemctl restart systemd-journald", "systemd-journald");
    }

    /// Issue #43 review: a unit that is not there or masked has nothing running with
    /// lgp's settings, so its failed try-restart counts as done and leave finishes in
    /// one go, instead of keeping a reload that can never succeed. The answers are
    /// systemd 259's (WSL Ubuntu, as root): a missing unit fails with exit 5, a masked
    /// one succeeds; "refused" is a masked unit's answer to `restart`, as an older
    /// systemd may give it to `try-restart` too. One rule for the three extensions
    /// (issue #110).
    #[test]
    fn leave_finishes_when_the_unit_is_missing_or_masked() {
        use crate::cse::{journald::JOURNALD_DROPIN, time::TIMESYNCD_DROPIN, updates::APT_UPGRADE_TIMER_DROPIN};
        let timesyncd = ["/usr/lib/systemd/systemd-timesyncd"];
        let cases: [(&str, &str, &[&str], &str, &str); 3] = [
            ("updates", APT_UPGRADE_TIMER_DROPIN, &[], "try-restart", "apt-daily-upgrade.timer"),
            ("time", TIMESYNCD_DROPIN, &timesyncd, "try-restart", "systemd-timesyncd"),
            ("journald", JOURNALD_DROPIN, &[], "restart", "systemd-journald"),
        ];
        for (owner, file, installed, verb, unit) in cases {
            let try_restart = format!("systemctl {verb} {unit}");
            for (case, code, said, load) in [
                ("not found", 5, format!("Failed to try-restart {unit}: Unit {unit} not found."), "not-found"),
                ("masked", 0, String::new(), "masked"),
                ("masked, refused", 1, format!("Failed to try-restart {unit}: Unit {unit} is masked."), "masked"),
            ] {
                let (_d, sys, fake) = joined_with_file(UBUNTU, owner, file, installed);
                fake.respond(&try_restart, code, &said);
                fake.respond(&format!("systemctl show -p LoadState --value {unit}"), 0, &format!("{load}\n"));

                leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
                assert!(fake.ran(&try_restart), "{owner}, {case}: {:?}", fake.commands());
                assert!(Config::load(&sys).unwrap().is_none(), "{owner}, {case}: leave did not finish");
                assert!(!sys.exists(STATE_DIR), "{owner}, {case}: {STATE_DIR} survived");
            }
        }
    }

    /// Issue #43 review: on RHEL, leave's revert can fail both to put dnf-automatic.timer's
    /// enablement back and to reload systemd. Leave names both: the reload, and the
    /// record of the enablement still to put back.
    #[test]
    fn leave_names_a_failed_reload_and_the_other_records() {
        use crate::cse::updates::DNF_TIMER_DROPIN;
        let rocky = "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n";
        let (_d, sys, fake) = joined_with_file(rocky, "updates", DNF_TIMER_DROPIN, &[]);
        let mut st = State::load(&sys).unwrap();
        // lgp disabled the timer the admin had enabled ("Off").
        st.cse_set("updates", &serde_json::json!({"timer_was": "enabled"}));
        st.save(&sys).unwrap();
        fake.respond("systemctl is-enabled dnf-automatic.timer", 1, "disabled\n");
        fake.respond("systemctl daemon-reload", 1, "Failed to reload daemon: Transport endpoint is not connected");
        fake.respond("systemctl enable --now dnf-automatic.timer", 1, "Failed to enable unit: Transport endpoint is not connected");

        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert!(fake.ran("systemctl enable --now dnf-automatic.timer"), "{:?}", fake.commands());
        assert!(sys.exists(STATE_FILE) && Config::load(&sys).unwrap().is_some(), "leave dropped what it must retry");
        let st = State::load(&sys).unwrap();
        assert_eq!(st.cse["updates"]["timer_was"], "enabled", "{:?}", st.cse["updates"]);
        let left = leftovers(&st, &BTreeSet::new());
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left[0].starts_with("updates: `systemctl daemon-reload` failed: ") && left[0].contains("fix that, so that it can restart"), "{left:?}");
        assert_eq!(left[1], "updates (records left to revert)", "{left:?}");
    }

    #[test]
    fn leave_keep_policy_keeps_the_state() {
        let (_d, sys, _fake) = testing::sys();
        joined_with_policy_state(&sys);
        leave(&sys, &KEEP_POLICY, &mut std::io::sink()).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), "original\n");
        let st = State::load(&sys).unwrap();
        assert_eq!(st.owned_by("user-scripts:jdoe").len(), 1, "a later leave needs the state to revert");
        assert!(!st.cse.contains_key(OWNER));
        assert_eq!(std::fs::read_to_string(sys.path(PAM_ENV_FILE)).unwrap(), "A=\"1\"\n", "policy kept");
    }

    #[test]
    fn leave_removes_the_unused_pam_env_placeholder() {
        let (_d, sys, _fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), ..Default::default() });
        sys.write_file(PAM_ENV_FILE, environment::pam_env_placeholder().as_bytes(), 0o644).unwrap();
        leave(&sys, &KEEP_POLICY, &mut std::io::sink()).unwrap();
        assert!(!sys.exists(PAM_ENV_FILE));
    }

    /// What the lgp .deb or .rpm installs, as far as join and leave care.
    fn install_package(sys: &Sys) {
        for (name, text) in units::UNITS {
            sys.write_file(format!("{}/{name}", units::PACKAGE_UNIT_DIR), text.as_bytes(), 0o644).unwrap();
        }
        sys.write_file(INSTALLED_BINARY, b"packaged lgp", 0o755).unwrap();
    }

    fn unit_files(sys: &Sys) -> Vec<String> {
        let arch = Distro::from_os_release("ID=arch");
        join_files(sys, &State::default(), &arch, "", "").unwrap().into_iter().map(|f| f.path).filter(|p| p.ends_with(".service")).collect()
    }

    #[test]
    fn ac3_join_writes_units_only_when_no_package_ships_them() {
        let (_d, sys, _fake) = testing::sys();
        assert_eq!(unit_files(&sys), ["/etc/systemd/system/lgp.service", "/etc/systemd/system/lgp-scripts.service"], "tarball install");
        install_package(&sys);
        assert!(unit_files(&sys).is_empty(), "package install: no duplicates in /etc/systemd/system");
    }

    #[test]
    fn ac3_join_copies_the_binary_only_on_tarball_installs() {
        let (d, sys, _fake) = testing::sys();
        let installed = || std::fs::read_to_string(sys.path(INSTALLED_BINARY)).unwrap();
        let download = d.path().join("home/admin/lgp");
        std::fs::create_dir_all(download.parent().unwrap()).unwrap();
        std::fs::write(&download, "tarball lgp").unwrap();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        install_binary(&sys, &download, &mut std::io::sink()).unwrap();
        assert_eq!(installed(), "tarball lgp");
        // Running the installed binary through another path (/sbin -> /usr/sbin, or
        // /usr/sbin -> bin): a copy onto itself would truncate it.
        std::os::unix::fs::symlink(sys.path("/usr/sbin"), sys.path("/sbin")).unwrap();
        install_binary(&sys, &sys.path("/sbin/lgp"), &mut std::io::sink()).unwrap();
        assert_eq!(installed(), "tarball lgp");
        // harden-root-writes AC3: the binary the daemon runs is replaced, not
        // truncated in place (which fails with ETXTBSY while it runs).
        use std::os::unix::fs::PermissionsExt;
        // bash, a program of its own (sleep may be a multi-call coreutils that goes by its name).
        std::fs::copy("/bin/bash", sys.path(INSTALLED_BINARY)).unwrap();
        // Another test's fork may briefly hold the copy's write descriptor: exec then fails with ETXTBSY.
        let spawn = || std::process::Command::new(sys.path(INSTALLED_BINARY)).args(["-c", "sleep 30; true"]).spawn();
        let mut running = (0..50).find_map(|_| spawn().map_err(|_| std::thread::sleep(std::time::Duration::from_millis(20))).ok()).expect("sleep runs");
        let replaced = install_binary(&sys, &download, &mut std::io::sink());
        let _ = running.kill();
        let _ = running.wait();
        replaced.unwrap();
        assert_eq!(installed(), "tarball lgp");
        assert_eq!(std::fs::metadata(sys.path(INSTALLED_BINARY)).unwrap().permissions().mode() & 0o777, 0o755);
        // A package install keeps the package's binary, whichever lgp runs join.
        install_package(&sys);
        install_binary(&sys, &download, &mut std::io::sink()).unwrap();
        assert_eq!(installed(), "packaged lgp");
    }

    #[test]
    fn ac3_leave_removes_units_join_wrote_and_keeps_package_files() {
        for (package, args) in [false, true].into_iter().flat_map(|p| [(p, &REVERT), (p, &KEEP_POLICY)]) {
            let (_d, sys, _fake) = testing::sys();
            if package {
                install_package(&sys);
            }
            joined(&sys, &JoinState { pam: "manual".into(), sssd_was_enabled: true, ..Default::default() });
            let mut st = State::load(&sys).unwrap();
            let arch = Distro::from_os_release("ID=arch");
            let files = join_files(&sys, &st, &arch, "sssd", "krb5").unwrap();
            state::sync_files(&sys, &mut st, OWNER, &files, &mut Vec::new(), None).unwrap();
            st.save(&sys).unwrap();
            assert_eq!(sys.exists("/etc/systemd/system/lgp.service"), !package);

            leave(&sys, args, &mut std::io::sink()).unwrap();
            assert!(!sys.exists("/etc/systemd/system/lgp.service") && !sys.exists("/etc/systemd/system/lgp-scripts.service"));
            assert!(!sys.exists("/etc/sssd/sssd.conf"));
            assert_eq!(sys.exists("/usr/lib/systemd/system/lgp.service"), package, "leave never removes package files");
            assert_eq!(sys.exists("/usr/lib/systemd/system/lgp-scripts.service"), package);
            assert_eq!(sys.exists(INSTALLED_BINARY), package);
        }
    }

    #[test]
    fn leave_on_debian_removes_what_join_added_and_clears_sssd() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "sss_cache");
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        // libnss-sss added sss before join took its backup.
        std::fs::write(sys.path("/etc/nsswitch.conf"), "passwd: files systemd sss\ngroup: files systemd sss\nnetgroup: nis sss\nhosts: files dns\n").unwrap();
        let before = Before { nsswitch_sss: vec!["netgroup".into()], pam_profiles: vec!["mkhomedir".into()] };
        joined(&sys, &JoinState { pam: "debian".into(), before: Some(before), ..Default::default() });
        leave(&sys, &KEEP_POLICY, &mut std::io::sink()).unwrap();

        let cmds = fake.commands();
        let pos = |c: &str| cmds.iter().position(|x| x == c).unwrap_or_else(|| panic!("{c} not run: {cmds:?}"));
        pos("pam-auth-update --remove lgp --disable sss");
        assert!(pos("sss_cache -E") < pos("systemctl stop sssd"));
        assert!(pos("systemctl stop sssd") < pos("systemctl disable --now sssd"));
        assert_eq!(
            std::fs::read_to_string(sys.path("/etc/nsswitch.conf")).unwrap(),
            "passwd: files systemd\ngroup: files systemd\nnetgroup: nis sss\nhosts: files dns\n"
        );
        for f in ["/var/lib/sss/mc/passwd", "/var/lib/sss/mc/group", "/var/lib/sss/db/cache_corp.example.com.ldb", "/var/lib/sss/db/cache_other.test.ldb"] {
            assert!(!sys.exists(f), "{f} survived leave");
        }
        assert!(Config::load(&sys).unwrap().is_none());
    }

    #[test]
    fn leave_keeps_other_sssd_domains_when_sssd_was_in_use() {
        let (_d, sys, fake) = testing::sys();
        joined(&sys, &JoinState { pam: "manual".into(), sssd_was_enabled: true, ..Default::default() });
        leave(&sys, &KEEP_POLICY, &mut std::io::sink()).unwrap();
        assert!(!sys.exists("/var/lib/sss/mc/passwd") && !sys.exists("/var/lib/sss/db/cache_corp.example.com.ldb"));
        assert!(sys.exists("/var/lib/sss/db/cache_other.test.ldb"));
        assert!(fake.ran("systemctl restart sssd"));
        assert!(!fake.ran("sss_cache"), "sss_cache is not installed");
    }

    #[test]
    fn leave_on_rhel9_selects_minimal_and_drops_the_lgp_profile() {
        let (_d, sys, fake) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc/authselect/custom/lgp")).unwrap();
        fake.respond("authselect list", 0, "- minimal\t Local users only for minimal installations\n- sssd\t Enable SSSD\n- custom/lgp\t Enable SSSD\n");
        joined(&sys, &JoinState { pam: "authselect:".into(), before: Some(Before::default()), ..Default::default() });
        leave(&sys, &KEEP_POLICY, &mut std::io::sink()).unwrap();
        assert!(fake.ran("authselect select minimal --force"), "{:?}", fake.commands());
        assert!(!sys.exists("/etc/authselect/custom/lgp"));
    }
}
