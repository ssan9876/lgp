//! Domain controller and site discovery via `adcli info`, which does the same
//! DNS SRV lookup + CLDAP "netlogon ping" Windows uses (DsGetDcName).

use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainInfo {
    pub domain_name: String,
    pub domain_short: String,
    pub domain_controller: String,
    pub computer_site: Option<String>,
}

pub fn adcli_info(sys: &Sys, domain: &str, dc: Option<&str>) -> Result<DomainInfo> {
    let mut cmd = Cmd::new("adcli").arg("info").timeout_secs(30);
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
    let mut dc_site = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().to_owned();
        match k.trim() {
            "domain-name" => info.domain_name = v,
            "domain-short" => info.domain_short = v,
            "domain-controller" => info.domain_controller = v,
            "domain-controller-site" => dc_site = Some(v),
            "computer-site" if !v.is_empty() => info.computer_site = Some(v),
            _ => {}
        }
    }
    if info.computer_site.is_none() {
        info.computer_site = dc_site.filter(|s| !s.is_empty());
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
                 [computer]\ncomputer-site = Branch\n";
        let i = parse_info(t);
        assert_eq!(i.domain_controller, "dc1.corp.example.com");
        assert_eq!(i.domain_short, "CORP");
        assert_eq!(i.computer_site.as_deref(), Some("Branch"));
        assert_eq!(parse_info("domain-controller = dc\ndomain-controller-site = HQ").computer_site.as_deref(), Some("HQ"));
    }
}
