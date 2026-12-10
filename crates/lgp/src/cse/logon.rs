//! Logon restrictions -> SSSD `ad_access_filter` in
//! `/etc/sssd/conf.d/90-lgp-logon.conf`.
//!
//! The filter is evaluated in addition to SSSD's GPO-based access control, so
//! Windows logon rights ("Allow log on locally", ...) keep working.

use super::{header, Cse, CseCtx, Outcome};
use crate::source::Principal;
use crate::state::DesiredFile;
use crate::sys::Cmd;
use anyhow::{bail, Result};
use lgp_core::dn::escape_filter;
use lgp_core::gpo::Scope;

pub const FILE: &str = "/etc/sssd/conf.d/90-lgp-logon.conf";
const IN_CHAIN: &str = "memberOf:1.2.840.113556.1.4.1941:=";

pub struct Logon;

/// Builds the LDAP filter from resolved group DNs and user names.
pub fn build_filter(allow_dns: &[String], allow_users: &[String], deny_dns: &[String]) -> Option<String> {
    let allow: Vec<String> = allow_dns
        .iter()
        .map(|dn| format!("({IN_CHAIN}{})", escape_filter(dn)))
        .chain(allow_users.iter().map(|u| format!("(sAMAccountName={})", escape_filter(Principal::sam_account_name(u)))))
        .collect();
    let mut parts = Vec::new();
    match allow.len() {
        0 => {}
        1 => parts.push(allow[0].clone()),
        _ => parts.push(format!("(|{})", allow.concat())),
    }
    parts.extend(deny_dns.iter().map(|dn| format!("(!({IN_CHAIN}{}))", escape_filter(dn))));
    match parts.len() {
        0 => None,
        1 => Some(parts.remove(0)),
        _ => Some(format!("(&{})", parts.concat())),
    }
}

impl Cse for Logon {
    fn id(&self) -> &'static str {
        "logon"
    }
    fn name(&self) -> &'static str {
        "Logon Restrictions"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let p = ctx.settings.policy("LogonRestrict");
        let (allow_groups, allow_users, deny_groups) =
            if p.enabled() { (p.list("AllowGroups"), p.list("AllowUsers"), p.list("DenyGroups")) } else { Default::default() };

        let mut desired = Vec::new();
        if !(allow_groups.is_empty() && allow_users.is_empty() && deny_groups.is_empty()) {
            let Some(dir) = ctx.directory else {
                return Ok(Outcome::NotApplicable("directory unreachable; keeping the previous logon restriction".into()));
            };
            let mut allow_dns = Vec::new();
            for g in &allow_groups {
                match dir.group_dn(g)? {
                    Some(dn) => allow_dns.push(dn),
                    None => bail!("allowed group {g:?} was not found in Active Directory; previous logon restriction kept"),
                }
            }
            let mut deny_dns = Vec::new();
            for g in &deny_groups {
                match dir.group_dn(g)? {
                    Some(dn) => deny_dns.push(dn),
                    None => ctx.warnings.push(format!("denied group {g:?} was not found in Active Directory")),
                }
            }
            if let Some(filter) = build_filter(&allow_dns, &allow_users, &deny_dns) {
                let domain = ctx.cfg.map(|c| c.sssd_domain()).unwrap_or_default();
                let body = format!("{}[domain/{domain}]\nad_access_filter = {filter}\n", header("#", "logon restrictions"));
                desired.push(DesiredFile::new(FILE, body, 0o600));
            }
        }
        if !ctx.sys.have("sssd") {
            ctx.sync_files(&[])?;
            return Ok(Outcome::NotApplicable("SSSD is not installed".into()));
        }
        if ctx.sync_files(&desired)? {
            ctx.sys.exec_ok(Cmd::new("systemctl").args(["restart", "sssd"]))?;
            let _ = ctx.sys.exec(Cmd::new("sss_cache").arg("-E"));
            ctx.changes.push("restarted sssd".into());
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::source::Directory;
    use crate::sys::testing::install;

    struct Dir;
    impl Directory for Dir {
        fn group_dn(&self, name: &str) -> Result<Option<String>> {
            Ok(match name {
                "Linux Users" => Some("CN=Linux Users,OU=Groups,DC=corp,DC=example,DC=com".into()),
                "Contractors" => Some("CN=Contractors,OU=Groups,DC=corp,DC=example,DC=com".into()),
                _ => None,
            })
        }
        fn sid_name(&self, _: &str) -> Result<Option<String>> {
            Ok(None)
        }
    }

    #[test]
    fn filter_shapes() {
        assert_eq!(build_filter(&[], &[], &[]), None);
        assert_eq!(build_filter(&["CN=A,DC=x".into()], &[], &[]).unwrap(), "(memberOf:1.2.840.113556.1.4.1941:=CN=A,DC=x)");
        assert_eq!(
            build_filter(&["CN=A,DC=x".into()], &["CORP\\bob".into()], &["CN=D,DC=x".into()]).unwrap(),
            "(&(|(memberOf:1.2.840.113556.1.4.1941:=CN=A,DC=x)(sAMAccountName=bob))(!(memberOf:1.2.840.113556.1.4.1941:=CN=D,DC=x)))"
        );
    }

    #[test]
    fn writes_snippet_and_keeps_previous_on_typo() {
        let mut h = Harness::new();
        install(&h.sys, "sssd");
        h.enable("LogonRestrict", &[("AllowGroups", Val::List(&["Linux Users"])), ("DenyGroups", Val::List(&["Contractors"]))]);
        let r = h.run_with(&Logon, Some(&Dir), None);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let f = h.file(FILE).unwrap();
        assert!(f.contains("[domain/corp.example.com]\n"));
        assert!(f.contains("(!(memberOf:1.2.840.113556.1.4.1941:=CN=Contractors,"));
        assert!(h.fake.ran("systemctl restart sssd"));

        h.enable("LogonRestrict", &[("AllowGroups", Val::List(&["Linux Userz"]))]);
        assert_eq!(h.run_with(&Logon, Some(&Dir), None).status, CseStatus::Error);
        assert!(h.file(FILE).unwrap().contains("Linux Users"));

        // Offline: keep what is there.
        assert_eq!(h.run_with(&Logon, None, None).status, CseStatus::NotApplicable);
        assert!(h.file(FILE).is_some());

        h.clear();
        assert_eq!(h.run_with(&Logon, None, None).status, CseStatus::Ok);
        assert!(h.file(FILE).is_none());
    }
}
