//! Domain controller and site discovery via `adcli info`, which does the same
//! DNS SRV lookup + CLDAP "netlogon ping" Windows uses (DsGetDcName).

use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainInfo {
    pub domain_name: String,
    pub domain_short: String,
    pub domain_controller: String,
    /// The site of `domain_controller`.
    pub domain_controller_site: Option<String>,
    /// Every domain controller adcli found (`domain-controllers`), in its order.
    pub domain_controllers: Vec<String>,
    pub computer_site: Option<String>,
}

/// How long `adcli` waits for a TCP connection to one domain controller
/// (libldap's `NETWORK_TIMEOUT`, which `adcli` has no option for). Without it a
/// domain controller that answers nothing (stopped behind a router, a firewall
/// that drops) holds `adcli info` for the kernel's SYN retries, about two
/// minutes, before it tries the next one; with it, the next is found within
/// seconds (docs/LAB.md "Several domain controllers", row 3).
const CONNECT_TIMEOUT_SECS: &str = "5";

pub fn adcli_info(sys: &Sys, domain: &str, dc: Option<&str>) -> Result<DomainInfo> {
    let mut cmd = Cmd::new("adcli").arg("info").env("LDAPNETWORK_TIMEOUT", CONNECT_TIMEOUT_SECS).timeout_secs(30);
    if let Some(dc) = dc {
        cmd = cmd.arg(format!("--domain-controller={dc}"));
    }
    let out = sys.query(cmd.arg(domain))?;
    if !out.ok() {
        bail!(
            "cannot find a domain controller for {domain}: {}\n\
             Check that this computer uses the domain's DNS servers (the _ldap._tcp.dc._msdcs.{domain} SRV record must resolve).",
            out.error_text()
        );
    }
    let info = parse_info(&out.stdout);
    if info.domain_controller.is_empty() {
        bail!("adcli info returned no domain controller for {domain}");
    }
    Ok(info)
}

pub fn parse_info(text: &str) -> DomainInfo {
    let mut info = DomainInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().to_owned();
        match k.trim() {
            "domain-name" => info.domain_name = v,
            "domain-short" => info.domain_short = v,
            "domain-controller" => info.domain_controller = v,
            "domain-controller-site" if !v.is_empty() => info.domain_controller_site = Some(v),
            "domain-controllers" => info.domain_controllers = v.split_whitespace().map(str::to_owned).collect(),
            "computer-site" if !v.is_empty() => info.computer_site = Some(v),
            _ => {}
        }
    }
    if info.computer_site.is_none() {
        info.computer_site = info.domain_controller_site.clone();
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_adcli_info() {
        let t = "[domain]\ndomain-name = corp.example.com\ndomain-short = CORP\ndomain-forest = corp.example.com\n\
                 domain-controller = dc1.corp.example.com\ndomain-controller-site = HQ\ndomain-controller-flags = gc ldap ds kdc\n\
                 domain-controller-usable = yes\ndomain-controllers = dc1.corp.example.com dc2.corp.example.com\n\
                 [computer]\ncomputer-site = Branch\n";
        let i = parse_info(t);
        assert_eq!(i.domain_controller, "dc1.corp.example.com");
        assert_eq!(i.domain_controller_site.as_deref(), Some("HQ"));
        assert_eq!(i.domain_controllers, ["dc1.corp.example.com", "dc2.corp.example.com"]);
        assert_eq!(i.domain_short, "CORP");
        assert_eq!(i.computer_site.as_deref(), Some("Branch"));
        assert_eq!(parse_info("domain-controller = dc\ndomain-controller-site = HQ").computer_site.as_deref(), Some("HQ"));
    }

    /// Row 3 of the multi-DC lab: `adcli info` gets a short connect timeout,
    /// so a site's domain controller that answers nothing does not hold the
    /// discovery past its own 30 seconds; also with a domain controller named.
    #[test]
    fn discovery_bounds_each_connection() {
        for dc in [None, Some("dc2.corp.example.com")] {
            let (_d, sys, fake) = crate::sys::testing::sys();
            fake.respond("adcli info", 0, "domain-controller = dc1.corp.example.com\n");
            assert_eq!(adcli_info(&sys, "corp.example.com", dc).unwrap().domain_controller, "dc1.corp.example.com");
            let ran = fake.cmds_of("adcli info");
            assert_eq!(ran.len(), 1);
            assert!(ran[0].env.iter().any(|(k, v)| k == "LDAPNETWORK_TIMEOUT" && v == "5"), "{:?}", ran[0].env);
            assert!(ran[0].timeout.is_some_and(|t| t > std::time::Duration::from_secs(10)), "time for two domain controllers");
        }
    }
}
