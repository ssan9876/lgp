//! `lgp join` and `lgp leave`: an all-in-one domain join built on adcli
//! (computer account + keytab) and SSSD (identities, logins, Kerberos), the
//! same components realmd uses, plus lgp's own service and PAM hook.

use crate::ad::discover;
use crate::config::{Config, CACHE_DIR, INSTALLED_BINARY, STATE_DIR};
use crate::cse::CseStatus;
use crate::distro::{Distro, Family};
use crate::engine::Engine;
use crate::state::{self, DesiredFile, State};
use crate::sys::{Cmd, Sys};
use crate::units;
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::io::BufRead;

const OWNER: &str = "join";

#[derive(clap::Args, Debug)]
pub struct JoinArgs {
    /// DNS name of the Active Directory domain, e.g. corp.example.com
    pub domain: String,
    /// Domain account allowed to join computers
    #[arg(short = 'U', long = "user", default_value = "Administrator")]
    pub user: String,
    /// OU for the computer account, e.g. "OU=Linux,DC=corp,DC=example,DC=com"
    #[arg(long)]
    pub ou: Option<String>,
    /// Computer account name (default: the host name, upper case, 15 characters max)
    #[arg(long)]
    pub computer_name: Option<String>,
    /// Use this domain controller instead of discovering one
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
struct JoinState {
    /// How the PAM hook was installed: "debian", "authselect:<previous profile>", or "manual".
    pam: String,
    sssd_was_enabled: bool,
    keytab_existed: bool,
}

fn step(msg: &str) {
    println!("==> {msg}");
}

pub fn required_packages(family: Family) -> Vec<&'static str> {
    match family {
        Family::Debian => vec!["adcli", "sssd", "sssd-ad", "sssd-tools", "libnss-sss", "libpam-sss", "krb5-user", "ldap-utils", "smbclient"],
        Family::RedHat => {
            vec!["adcli", "sssd", "sssd-ad", "sssd-tools", "krb5-workstation", "openldap-clients", "samba-client", "oddjob", "oddjob-mkhomedir", "authselect"]
        }
        Family::Suse => vec!["adcli", "sssd", "sssd-ad", "sssd-tools", "krb5-client", "openldap2-client", "samba-client"],
        Family::Arch => vec!["adcli", "sssd", "krb5", "openldap", "smbclient"],
        Family::Unknown => vec![],
    }
}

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

pub fn sssd_conf(domain: &str, realm: &str, fqdn: &str, fully_qualified: bool) -> String {
    let (fq, home) = if fully_qualified { ("True", "/home/%u@%d") } else { ("False", "/home/%u") };
    format!(
        "# Written by `lgp join`. Put local additions in /etc/sssd/conf.d/.\n\
         [sssd]\ndomains = {domain}\nservices = nss, pam\n\n\
         [domain/{domain}]\nid_provider = ad\naccess_provider = ad\nad_domain = {domain}\nkrb5_realm = {realm}\nad_hostname = {fqdn}\n\
         cache_credentials = True\nkrb5_store_password_if_offline = True\nldap_id_mapping = True\n\
         use_fully_qualified_names = {fq}\nfallback_homedir = {home}\ndefault_shell = /bin/bash\n\
         # Enforce Windows logon rights from GPOs (Allow/Deny log on locally, through Remote Desktop Services, ...).\n\
         ad_gpo_access_control = enforcing\n"
    )
}

/// Adds `sss` to the passwd/group/shadow lines of nsswitch.conf if missing.
pub fn nsswitch_with_sss(text: &str) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            let key = l.split(':').next().unwrap_or("").trim();
            if ["passwd", "group", "shadow"].contains(&key) && !l.trim_start().starts_with('#') && !l.split_whitespace().any(|w| w == "sss") {
                changed = true;
                format!("{} sss", l.trim_end())
            } else {
                l.to_owned()
            }
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

fn read_password(prompt: &str, from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        rpassword::prompt_password(prompt).context("cannot read the password")
    }
}

pub fn join(sys: &Sys, args: &JoinArgs) -> Result<()> {
    if let Some(cfg) = Config::load(sys)? {
        bail!("this computer is already joined to {} as {}; run `lgp leave` first", cfg.domain, cfg.computer_account);
    }
    let distro = Distro::detect(sys);
    let domain = args.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let realm = domain.to_ascii_uppercase();
    println!("Joining {} ({}) to {domain}", distro.pretty_name, std::env::consts::ARCH);

    if !args.no_install {
        let pkgs: Vec<String> = required_packages(distro.family).into_iter().map(str::to_owned).collect();
        if pkgs.is_empty() {
            println!(
                "    unknown distribution {:?}: install adcli, sssd (with the AD provider), MIT Kerberos clients, ldapsearch and smbclient yourself",
                distro.id
            );
        } else {
            step(&format!("Installing {}", pkgs.join(" ")));
            distro.install_packages(sys, &pkgs)?;
        }
    }
    let missing: Vec<&str> = ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"].into_iter().filter(|p| !sys.have(p)).collect();
    if !missing.is_empty() && !sys.dry_run {
        bail!("required programs are missing: {}", missing.join(", "));
    }

    step("Finding a domain controller");
    let info = discover::adcli_info(sys, &domain, args.dc.as_deref())?;
    let dc = args.dc.clone().unwrap_or(info.domain_controller.clone());
    println!("    domain controller {dc}, site {}", info.computer_site.as_deref().unwrap_or("(none)"));

    let hostname = sys.read_string_opt("/proc/sys/kernel/hostname")?.unwrap_or_default().trim().to_owned();
    let computer = args.computer_name.clone().map(|c| c.to_ascii_uppercase()).unwrap_or_else(|| default_computer_name(&hostname));
    if computer.is_empty() || computer.len() > 15 {
        bail!("computer name {computer:?} must be 1-15 characters (use --computer-name)");
    }
    let short = hostname.split('.').next().unwrap_or(&hostname).to_ascii_lowercase();
    let fqdn = if hostname.contains('.') { hostname.to_ascii_lowercase() } else { format!("{short}.{domain}") };

    let password = read_password(&format!("Password for {}@{realm}: ", args.user), args.password_stdin)?;
    let mut st = State::load(sys)?;
    let mut js = JoinState { keytab_existed: sys.exists("/etc/krb5.keytab"), ..Default::default() };
    js.sssd_was_enabled = sys.query(Cmd::new("systemctl").args(["is-enabled", "--quiet", "sssd"]))?.ok();

    step(&format!("Creating computer account {computer}$"));
    let mut cmd = Cmd::new("adcli")
        .args(["join", &format!("--domain={domain}"), &format!("--domain-realm={realm}"), &format!("--domain-controller={dc}")])
        .args([format!("--login-user={}", args.user), "--stdin-password".into(), format!("--computer-name={computer}"), format!("--host-fqdn={fqdn}")])
        .args([
            format!("--os-name={}", if distro.name.is_empty() { "Linux".into() } else { distro.name.clone() }),
            format!("--os-version={}", distro.version_id),
        ])
        .args(["--host-keytab=/etc/krb5.keytab"])
        .stdin(format!("{password}\n"))
        .timeout_secs(180);
    if let Some(ou) = &args.ou {
        cmd = cmd.arg(format!("--domain-ou={ou}"));
    }
    let out = sys.exec(cmd)?;
    if !out.ok() {
        bail!("adcli could not join the domain: {}", out.error_text());
    }

    step("Configuring Kerberos, SSSD and lgp");
    let mut desired = vec![
        DesiredFile::new("/etc/krb5.conf", krb5_conf(&domain, &realm, sys.exists("/etc/krb5.conf.d")), 0o644),
        DesiredFile::new("/etc/sssd/sssd.conf", sssd_conf(&domain, &realm, &fqdn, args.fully_qualified_names), 0o600),
        DesiredFile::new(units::LGP_SERVICE_PATH, units::LGP_SERVICE, 0o644),
        DesiredFile::new(units::SCRIPTS_SERVICE_PATH, units::SCRIPTS_SERVICE, 0o644),
    ];
    if let Some(ns) = sys.read_string_opt("/etc/nsswitch.conf")?.and_then(|t| nsswitch_with_sss(&t)) {
        desired.push(DesiredFile::new("/etc/nsswitch.conf", ns, 0o644));
    }
    if distro.family == Family::Debian {
        desired.push(DesiredFile::new(units::DEBIAN_PAM_PROFILE_PATH, units::DEBIAN_PAM_PROFILE, 0o644));
    }
    let mut changes = Vec::new();
    state::sync_files(sys, &mut st, OWNER, &desired, &mut changes, None)?;

    // Install ourselves where the units expect us.
    let exe = std::env::current_exe().context("cannot locate the lgp binary")?;
    if exe != sys.path(INSTALLED_BINARY) && !sys.dry_run {
        std::fs::copy(&exe, sys.path(INSTALLED_BINARY)).with_context(|| format!("cannot install {INSTALLED_BINARY}"))?;
    }

    js.pam = configure_pam(sys, &distro)?;
    sys.exec_ok(Cmd::new("systemctl").args(["enable", "sssd"]))?;
    sys.exec_ok(Cmd::new("systemctl").args(["restart", "sssd"]))?;

    Config {
        domain: domain.clone(),
        realm: realm.clone(),
        computer_account: format!("{computer}$"),
        keytab: "/etc/krb5.keytab".into(),
        domain_controller: args.dc.clone(),
        site: None,
        sssd_domain: None,
        network_timeout_secs: 20,
    }
    .save(sys)?;
    st.cse_set(OWNER, &js);
    st.save(sys)?;

    step("Applying Group Policy");
    sys.exec_ok(Cmd::new("systemctl").arg("daemon-reload"))?;
    sys.exec_ok(Cmd::new("systemctl").args(["enable", "lgp.service", "lgp-scripts.service"]))?;
    // Starting the service runs the first refresh (ExecStartPre=lgp update).
    let started = sys.exec(Cmd::new("systemctl").args(["start", "lgp.service"]).timeout_secs(1800))?;
    if !started.ok() {
        println!("    lgp.service did not start: {}", started.error_text());
    }
    if let Ok(Some(r)) = crate::rsop::load(sys, "machine") {
        println!("\n{}", crate::rsop::render(&r, false));
    }
    println!("Joined {domain} as {computer}$.");
    println!("Next: copy the Linux ADMX templates to the Central Store (see `lgp admx --help`) and link GPOs to this computer's OU.");
    if js.pam == "manual" {
        println!(
            "\nThis distribution needs manual PAM setup. Add pam_sss (auth, account, password, session), pam_mkhomedir \
             (session) and this line to the session stack:\n    {}",
            units::PAM_LINE
        );
    }
    Ok(())
}

/// Enables SSSD, home directory creation and the lgp session hook in PAM, the
/// way each distribution expects. Returns how it was done (for `leave`).
fn configure_pam(sys: &Sys, distro: &Distro) -> Result<String> {
    match distro.family {
        Family::Debian => {
            let _ = sys.exec(Cmd::new("pam-auth-update").args(["--enable", "sss", "mkhomedir", "lgp"]));
            Ok("debian".into())
        }
        Family::RedHat if sys.have("authselect") => {
            let previous = sys.query(Cmd::new("authselect").args(["current", "--raw"]))?;
            let previous = if previous.ok() { previous.stdout.trim().to_owned() } else { String::new() };
            let _ = sys.exec(Cmd::new("authselect").args(["create-profile", "lgp", "-b", "sssd", "--symlink-meta", "--symlink-nsswitch", "--symlink-dconf"]));
            if !sys.dry_run {
                for f in ["system-auth", "password-auth"] {
                    let p = format!("/etc/authselect/custom/lgp/{f}");
                    let text = sys.read_string_opt(&p)?.unwrap_or_default();
                    if !text.contains("lgp pam") && !text.is_empty() {
                        sys.write_file(&p, format!("{}\n{}\n", text.trim_end(), units::PAM_LINE).as_bytes(), 0o644)?;
                    }
                }
            }
            sys.exec_ok(Cmd::new("authselect").args(["select", "custom/lgp", "with-mkhomedir", "--force"]))?;
            let _ = sys.exec(Cmd::new("systemctl").args(["enable", "--now", "oddjobd"]));
            Ok(format!("authselect:{previous}"))
        }
        Family::Suse if sys.have("pam-config") => {
            let _ = sys.exec(Cmd::new("pam-config").args(["-a", "--sss", "--mkhomedir"]));
            Ok("manual".into())
        }
        _ => Ok("manual".into()),
    }
}

pub fn leave(sys: &Sys, args: &LeaveArgs) -> Result<()> {
    let cfg = Config::require(sys)?;
    let password = match &args.user {
        Some(u) => Some(read_password(&format!("Password for {u}@{}: ", cfg.realm), args.password_stdin)?),
        None => None,
    };

    if !args.keep_policy {
        step("Reverting Group Policy settings");
        let _lock = crate::engine::lock(sys)?;
        let engine = Engine::new(sys, Some(&cfg));
        for r in engine.revert_all(Scope::Machine, None)? {
            if r.status == CseStatus::Error {
                println!("    {}: {}", r.name, r.detail.unwrap_or_default());
            }
            for c in r.changes {
                println!("    {}: {c}", r.name);
            }
        }
    }
    let _ = sys.exec(Cmd::new("systemctl").args(["disable", "--now", "lgp.service", "lgp-scripts.service"]));

    let mut st = State::load(sys)?;
    let js: JoinState = st.cse_get(OWNER);
    step("Removing the PAM hook");
    if js.pam == "debian" {
        let _ = sys.exec(Cmd::new("pam-auth-update").args(["--remove", "lgp"]));
    } else if let Some(prev) = js.pam.strip_prefix("authselect:") {
        let mut words: Vec<&str> = prev.split_whitespace().collect();
        if words.is_empty() {
            words.push("local");
        }
        let _ = sys.exec(Cmd::new("authselect").arg("select").args(words).arg("--force"));
    }

    if let (Some(user), Some(pw)) = (&args.user, password) {
        step(&format!("Deleting computer account {}", cfg.computer_account));
        let out = sys.exec(
            Cmd::new("adcli")
                .args(["delete-computer", &format!("--domain={}", cfg.domain), &format!("--login-user={user}"), "--stdin-password", cfg.computer_name()])
                .stdin(format!("{pw}\n"))
                .timeout_secs(120),
        )?;
        if !out.ok() {
            println!("    could not delete the computer account: {}", out.error_text());
        }
    }

    step("Restoring Kerberos, SSSD and NSS configuration");
    let mut changes = Vec::new();
    state::sync_files(sys, &mut st, OWNER, &[], &mut changes, None)?;
    st.cse.remove(OWNER);
    st.save(sys)?;
    if !js.keytab_existed {
        sys.remove_file("/etc/krb5.keytab")?;
    }
    let _ = sys.exec(Cmd::new("systemctl").arg("daemon-reload"));
    if js.sssd_was_enabled {
        let _ = sys.exec(Cmd::new("systemctl").args(["restart", "sssd"]));
    } else {
        let _ = sys.exec(Cmd::new("systemctl").args(["disable", "--now", "sssd"]));
    }
    sys.remove_file(crate::config::CONFIG_PATH)?;
    if !sys.dry_run {
        let _ = std::fs::remove_dir_all(sys.path(format!("{STATE_DIR}/rsop")));
        let _ = std::fs::remove_dir_all(sys.path(format!("{STATE_DIR}/scripts")));
        let _ = std::fs::remove_dir_all(sys.path(CACHE_DIR));
        let _ = std::fs::remove_file(sys.path(format!("{STATE_DIR}/machine.ccache")));
    }
    println!("Left {}. {INSTALLED_BINARY} was kept so the computer can join again.", cfg.domain);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn nsswitch_editing() {
        let t = "# comment\npasswd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts: files dns\n";
        let n = nsswitch_with_sss(t).unwrap();
        assert!(n.contains("passwd:         files systemd sss\n"));
        assert!(n.contains("shadow:         files sss\n"));
        assert!(n.contains("hosts: files dns\n"));
        assert_eq!(nsswitch_with_sss(&n), None);
    }
}
