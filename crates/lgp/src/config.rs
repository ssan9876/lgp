//! `/etc/lgp/lgp.toml`, written by `lgp join`.

use crate::sys::Sys;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const CONFIG_PATH: &str = "/etc/lgp/lgp.toml";
pub const STATE_DIR: &str = "/var/lib/lgp";
pub const CACHE_DIR: &str = "/var/cache/lgp";
pub const LOCAL_POLICY_DIR: &str = "/etc/lgp/local";
pub const INSTALLED_BINARY: &str = "/usr/sbin/lgp";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// DNS domain, e.g. `corp.example.com`.
    pub domain: String,
    /// Kerberos realm, e.g. `CORP.EXAMPLE.COM`.
    pub realm: String,
    /// The computer's sAMAccountName, e.g. `LINUX01$`.
    pub computer_account: String,
    #[serde(default = "default_keytab")]
    pub keytab: String,
    /// A preferred domain controller, an admin's choice (`lgp join --dc` does
    /// not write it): refreshes, the change watch and `lgp leave` try it first,
    /// and use the one discovery finds when it does not answer within
    /// `network_timeout_secs`, with one warning ([`crate::ad::preferred`]). Not a pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_controller: Option<String>,
    /// Override the AD site instead of discovering it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Name of the `[domain/...]` section in sssd.conf (defaults to `domain`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sssd_domain: Option<String>,
    /// Timeout for each LDAP/SMB operation.
    #[serde(default = "default_timeout")]
    pub network_timeout_secs: u64,
}

fn default_keytab() -> String {
    "/etc/krb5.keytab".into()
}

fn default_timeout() -> u64 {
    20
}

impl Config {
    pub fn load(sys: &Sys) -> Result<Option<Config>> {
        match sys.read_string_opt(CONFIG_PATH)? {
            None => Ok(None),
            Some(t) => Ok(Some(toml::from_str(&t).with_context(|| format!("invalid {CONFIG_PATH}"))?)),
        }
    }

    pub fn require(sys: &Sys) -> Result<Config> {
        Config::load(sys)?.context("this computer is not joined to a domain (run `lgp join <domain>` first)")
    }

    pub fn save(&self, sys: &Sys) -> Result<()> {
        let body = format!("# Linux Group Policy agent configuration (written by `lgp join`).\n{}", toml::to_string_pretty(self)?);
        sys.write_file(CONFIG_PATH, body.as_bytes(), 0o644)
    }

    pub fn machine_principal(&self) -> String {
        format!("{}@{}", self.computer_account, self.realm)
    }

    pub fn sssd_domain(&self) -> String {
        self.sssd_domain.clone().unwrap_or_else(|| self.domain.to_ascii_lowercase())
    }

    /// `LINUX01$` -> `LINUX01`
    pub fn computer_name(&self) -> &str {
        self.computer_account.trim_end_matches('$')
    }
}
