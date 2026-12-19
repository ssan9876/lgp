//! Privileges -> `/etc/sudoers.d/lgp`, validated with `visudo -c`.

use super::gpp::local_users_groups::{sudoers, sudoers_reads_dropins};
use super::groups::GroupNames;
use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::Cmd;
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;

pub const FILE: &str = "/etc/sudoers.d/lgp";

pub struct Sudo;

/// Escapes a user or group name for sudoers.
pub fn escape(name: &str) -> String {
    let mut o = String::new();
    for c in name.chars() {
        if c.is_whitespace() || ",:=\\()!#\"".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

impl Cse for Sudo {
    fn id(&self) -> &'static str {
        "sudo"
    }
    fn name(&self) -> &'static str {
        "Privileges (sudo)"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut lines = Vec::new();
        let p = s.policy("SudoAdmins");
        if p.enabled() {
            let tag = if p.bool("NoPassword") { "NOPASSWD: " } else { "" };
            let names = GroupNames::new(ctx.sys);
            for g in p.list("Groups") {
                lines.push(format!("%{} ALL=(ALL:ALL) {tag}ALL", escape(&names.canonical(&g, &mut ctx.warnings))));
            }
            for u in p.list("Users") {
                lines.push(format!("{} ALL=(ALL:ALL) {tag}ALL", escape(&u)));
            }
        }
        let p = s.policy("SudoRules");
        if p.enabled() {
            lines.extend(p.list("Rules"));
        }
        if !lines.is_empty() && !ctx.sys.have("sudo") {
            ctx.sync_files(&[])?;
            return Ok(Outcome::NotApplicable("sudo is not installed".into()));
        }
        let desired: Vec<DesiredFile> = if lines.is_empty() {
            Vec::new()
        } else {
            if !sudoers_reads_dropins(ctx.sys) {
                let (path, _) = sudoers(ctx.sys);
                ctx.warnings.push(format!("{path} has no `@includedir /etc/sudoers.d`; GPO sudo rules will be ignored by sudo"));
            }
            vec![DesiredFile::new(FILE, format!("{}{}\n", header("#", "sudo privileges"), lines.join("\n")), 0o440)]
        };
        let path = ctx.sys.path(FILE).display().to_string();
        ctx.sync_files_validated(&desired, &|sys| {
            if !sys.have("visudo") || !std::path::Path::new(&path).exists() {
                return Ok(());
            }
            let out = sys.query(Cmd::new("visudo").args(["-c", "-q", "-f", &path]))?;
            if !out.ok() {
                bail!("visudo rejected the GPO sudo rules, previous rules kept: {}", out.error_text());
            }
            Ok(())
        })?;
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    #[test]
    fn grants_and_validates() {
        let mut h = Harness::new();
        install(&h.sys, "sudo");
        install(&h.sys, "visudo");
        h.put("/etc/sudoers", "@includedir /etc/sudoers.d\n");
        h.put("/etc/sssd/sssd.conf", "[domain/corp.example.com]\nid_provider = ad\n");
        h.fake.respond("getent group Linux Admins", 0, "linux admins:*:1668600512:jdoe\n");
        h.enable("SudoAdmins", &[("Groups", Val::List(&["Linux Admins"])), ("Users", Val::List(&["jdoe"])), ("NoPassword", Val::Num(1))]);
        h.enable("SudoRules", &[("Rules", Val::List(&["%helpdesk ALL=(root) /usr/bin/systemctl restart nginx"]))]);
        let r = h.run(&Sudo);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let f = h.file(FILE).unwrap();
        assert!(f.contains("%linux\\ admins ALL=(ALL:ALL) NOPASSWD: ALL\n"));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert!(f.contains("jdoe ALL=(ALL:ALL) NOPASSWD: ALL\n"));
        assert!(f.contains("%helpdesk ALL=(root) /usr/bin/systemctl restart nginx\n"));
        assert!(h.fake.ran("visudo -c -q -f"));

        h.fake.respond("visudo", 1, "syntax error");
        h.enable("SudoRules", &[("Rules", Val::List(&["this is not sudoers"]))]);
        assert_eq!(h.run(&Sudo).status, CseStatus::Error);
        assert!(!h.file(FILE).unwrap().contains("this is not sudoers"));

        h.clear();
        assert_eq!(h.run(&Sudo).status, CseStatus::Ok);
        assert!(h.file(FILE).is_none());
    }

    /// The lab on openSUSE Leap 16 and Tumbleweed: no /etc/sudoers, sudo reads
    /// /usr/etc/sudoers, which includes /etc/sudoers.d. lgp warned that its rules
    /// would be ignored; they were not.
    #[test]
    fn opensuse_vendor_sudoers_is_the_one_read() {
        let mut h = Harness::new();
        install(&h.sys, "sudo");
        h.put("/usr/etc/sudoers", "root ALL=(ALL:ALL) ALL\n@includedir /usr/etc/sudoers.d\n@includedir /etc/sudoers.d\n");
        h.enable("SudoRules", &[("Rules", Val::List(&["%helpdesk ALL=(root) /usr/bin/true"]))]);
        let r = h.run(&Sudo);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);

        h.put("/usr/etc/sudoers", "root ALL=(ALL:ALL) ALL\n@includedir /usr/etc/sudoers.d\n");
        let r = h.run(&Sudo);
        assert_eq!(r.warnings, ["/usr/etc/sudoers has no `@includedir /etc/sudoers.d`; GPO sudo rules will be ignored by sudo"]);

        // /etc/sudoers, when there is one, is the file sudo reads.
        h.put("/usr/etc/sudoers", "@includedir /etc/sudoers.d\n");
        h.put("/etc/sudoers", "root ALL=(ALL:ALL) ALL\n");
        let r = h.run(&Sudo);
        assert_eq!(r.warnings, ["/etc/sudoers has no `@includedir /etc/sudoers.d`; GPO sudo rules will be ignored by sudo"]);
    }

    #[test]
    fn escaping() {
        assert_eq!(escape("Domain Admins@corp"), "Domain\\ Admins@corp");
        assert_eq!(escape("a,b:c"), "a\\,b\\:c");
    }
}
