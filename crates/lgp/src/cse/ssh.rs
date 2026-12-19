//! SSH Server policies -> `/etc/ssh/sshd_config.d/00-lgp.conf`.
//!
//! sshd uses the first value it reads for each keyword, and distributions
//! include `sshd_config.d/*.conf` at the top of `sshd_config`, so `00-lgp.conf`
//! takes precedence over local settings, like a GPO over local policy.

use super::groups::GroupNames;
use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Scope;

pub const DROPIN: &str = "/etc/ssh/sshd_config.d/00-lgp.conf";
pub const BANNER: &str = "/etc/ssh/lgp-banner";
const PRIVSEP_DIR: &str = "/run/sshd";

pub struct Ssh;

fn quote(s: &str) -> String {
    if s.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", s.replace('"', ""))
    } else {
        s.to_owned()
    }
}

/// The sshd_config sshd reads (/etc's, else openSUSE's /usr/etc/ssh/sshd_config),
/// whether it includes `/etc/ssh/sshd_config.d/*.conf`, and whether real directives
/// come before that Include (those would win over lgp's).
fn include_status(sys: &Sys) -> Result<(String, bool, bool)> {
    let (path, text) = sys.read_etc_or_vendor("/etc/ssh/sshd_config")?.unwrap_or_else(|| ("/etc/ssh/sshd_config".into(), String::new()));
    let mut directives_before = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // openSUSE's vendor file also includes /usr/etc/ssh/sshd_config.d (after /etc's).
        if line.to_ascii_lowercase().starts_with("include") && line.contains("sshd_config.d") && !line.contains("/usr/etc/") {
            return Ok((path, true, directives_before));
        }
        if line.to_ascii_lowercase().starts_with("match") {
            break;
        }
        directives_before = true;
    }
    Ok((path, false, directives_before))
}

/// `sshd -t` refuses to run without its privilege separation directory. On
/// Ubuntu 22.10+ sshd is socket-activated and /run/sshd is ssh.service's
/// RuntimeDirectory, so after a reboot it does not exist until the first
/// connection, and the policy could not be validated until then.
fn ensure_privsep_dir(sys: &Sys) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if sys.dry_run || sys.exists(PRIVSEP_DIR) {
        return Ok(());
    }
    sys.create_dir_all(PRIVSEP_DIR)?;
    let p = sys.path(PRIVSEP_DIR);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).with_context(|| format!("cannot set the mode of {}", p.display()))
}

impl Cse for Ssh {
    fn id(&self) -> &'static str {
        "ssh"
    }
    fn name(&self) -> &'static str {
        "SSH Server"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut lines: Vec<String> = Vec::new();
        let mut files = Vec::new();

        let p = s.policy("SshPermitRootLogin");
        if p.enabled() {
            lines.push(format!("PermitRootLogin {}", p.text("Mode")));
        } else if p.disabled() {
            lines.push("PermitRootLogin no".into());
        }
        let p = s.policy("SshPasswordAuthentication");
        if p.enabled() {
            lines.push("PasswordAuthentication yes".into());
        } else if p.disabled() {
            lines.push("PasswordAuthentication no".into());
            lines.push("KbdInteractiveAuthentication no".into());
        }
        let p = s.policy("SshAllowGroups");
        if p.enabled() {
            let groups = p.list("Groups");
            if !groups.is_empty() {
                let names = GroupNames::new(ctx.sys);
                let groups: Vec<String> = groups.iter().map(|g| quote(&names.canonical(g, &mut ctx.warnings))).collect();
                lines.push(format!("AllowGroups {}", groups.join(" ")));
            }
        }
        let p = s.policy("SshMaxAuthTries");
        if p.enabled() {
            lines.push(format!("MaxAuthTries {}", p.decimal("Tries")));
        }
        let p = s.policy("SshX11Forwarding");
        if p.enabled() {
            lines.push("X11Forwarding yes".into());
        } else if p.disabled() {
            lines.push("X11Forwarding no".into());
        }
        let p = s.policy("SshIdleTimeout");
        if p.enabled() {
            lines.push(format!("ClientAliveInterval {}", p.decimal("IntervalSeconds")));
            lines.push(format!("ClientAliveCountMax {}", p.decimal("CountMax")));
        }
        let p = s.policy("SshBanner");
        if p.enabled() {
            files.push(DesiredFile::new(BANNER, format!("{}\n", p.lines("Text").join("\n")), 0o644));
            lines.push(format!("Banner {BANNER}"));
        }
        let p = s.policy("SshCustomDirectives");
        if p.enabled() {
            lines.extend(p.list("Lines"));
        }

        if !ctx.sys.have("sshd") {
            ctx.sync_files(&[])?;
            return Ok(Outcome::NotApplicable("OpenSSH server is not installed".into()));
        }
        if !lines.is_empty() {
            let (config, included, shadowed) = include_status(ctx.sys)?;
            if !included {
                bail!("{config} does not include /etc/ssh/sshd_config.d/*.conf; add `Include /etc/ssh/sshd_config.d/*.conf` at its top");
            }
            if shadowed {
                ctx.warnings.push(format!("{config} sets directives before its Include line; those take precedence over GPO settings"));
            }
            files.push(DesiredFile::new(DROPIN, format!("{}{}\n", header("#", "SSH Server policies"), lines.join("\n")), 0o644));
        }

        let changed = ctx.sync_files_validated(&files, &|sys| {
            ensure_privsep_dir(sys)?;
            let out = sys.query(Cmd::new("sshd").arg("-t"))?;
            if !out.ok() {
                bail!("sshd rejected the GPO settings, previous configuration kept: {}", out.error_text());
            }
            Ok(())
        })?;
        if changed {
            for unit in ["sshd", "ssh"] {
                if ctx.sys.query(Cmd::new("systemctl").args(["is-active", "--quiet", unit]))?.ok() {
                    ctx.sys.exec_ok(Cmd::new("systemctl").args(["reload", unit]))?;
                    ctx.changes.push(format!("reloaded {unit}"));
                    break;
                }
            }
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    fn harness() -> Harness {
        let h = Harness::new();
        install(&h.sys, "sshd");
        h.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n");
        h
    }

    #[test]
    fn writes_validates_reloads_and_reverts() {
        let mut h = harness();
        h.enable("SshPermitRootLogin", &[("Mode", Val::Str("prohibit-password"))]);
        h.disable("SshPasswordAuthentication");
        h.enable("SshAllowGroups", &[("Groups", Val::List(&["linux admins", "ops"]))]);
        h.enable("SshBanner", &[("Text", Val::Lines(&["Authorized use only", "Line 2"]))]);
        h.fake.respond("systemctl is-active --quiet ssh", 0, "");
        h.fake.respond("systemctl is-active --quiet sshd", 3, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let conf = h.file(DROPIN).unwrap();
        assert!(conf.contains("PermitRootLogin prohibit-password\n"));
        assert!(conf.contains("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"));
        assert!(conf.contains("AllowGroups \"linux admins\" ops\n"));
        assert!(conf.contains("Banner /etc/ssh/lgp-banner\n"));
        assert_eq!(h.file(BANNER).unwrap(), "Authorized use only\nLine 2\n");
        assert!(h.fake.ran("sshd -t"));
        assert!(h.fake.ran("systemctl reload ssh"));

        h.clear();
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(h.file(DROPIN).is_none() && h.file(BANNER).is_none());
    }

    #[test]
    fn creates_the_privilege_separation_directory_before_validating() {
        use std::os::unix::fs::PermissionsExt;
        let mut h = harness();
        assert!(!h.sys.exists(PRIVSEP_DIR), "socket-activated sshd after a reboot");
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let mode = std::fs::metadata(h.sys.path(PRIVSEP_DIR)).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
        assert!(h.fake.ran("sshd -t"));
    }

    #[test]
    fn allow_groups_use_the_names_nss_reports() {
        let mut h = harness();
        h.put("/etc/sssd/sssd.conf", "[domain/corp.example.com]\nid_provider = ad\n");
        h.fake.respond("getent group Linux Admins", 0, "linux admins:*:1668600512:jdoe\n");
        h.fake.respond("getent group wheel", 0, "wheel:x:10:\n");
        h.fake.respond("getent group Gone Group", 2, "");
        h.enable("SshAllowGroups", &[("Groups", Val::List(&["Linux Admins", "wheel", "Gone Group"]))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file(DROPIN).unwrap().contains("AllowGroups \"linux admins\" wheel \"gone group\"\n"));
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("Gone Group"));
    }

    #[test]
    fn rejected_config_is_rolled_back() {
        let mut h = harness();
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        h.enable("SshCustomDirectives", &[("Lines", Val::List(&["NotARealKeyword yes"]))]);
        h.fake.respond("sshd -t", 255, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error);
        assert!(!h.file(DROPIN).unwrap().contains("NotARealKeyword"));
    }

    #[test]
    fn missing_include_is_an_error() {
        let mut h = harness();
        h.put("/etc/ssh/sshd_config", "Port 22\n");
        h.enable("SshX11Forwarding", &[]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
    }

    /// The lab on openSUSE Leap 16 and Tumbleweed: there is no /etc/ssh/sshd_config,
    /// sshd reads the vendor file, which includes /etc's drop-in directory first. lgp
    /// reported an error and wrote nothing.
    #[test]
    fn opensuse_vendor_sshd_config_is_the_one_read() {
        let mut h = Harness::new();
        install(&h.sys, "sshd");
        let vendor = "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\n\n# defaults\nInclude /usr/etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n";
        h.put("/usr/etc/ssh/sshd_config", vendor);
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file(DROPIN).unwrap().contains("MaxAuthTries 3\n"));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(h.file("/usr/etc/ssh/sshd_config").unwrap(), vendor, "the vendor file is not written");

        // Its own drop-in directory is not lgp's: without /etc's Include it is an error naming the file read.
        h.put("/usr/etc/ssh/sshd_config", "Include /usr/etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error);
        assert!(format!("{:?}", r.detail).contains("/usr/etc/ssh/sshd_config does not include"), "{:?}", r.detail);

        // An /etc file, when there is one, is the one sshd reads.
        h.put("/usr/etc/ssh/sshd_config", vendor);
        h.put("/etc/ssh/sshd_config", "Port 22\n");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
    }
}
