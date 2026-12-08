//! LDAP searches through OpenLDAP's `ldapsearch` with Kerberos (SASL/GSSAPI).
//!
//! Cyrus SASL negotiates signing and sealing, which AD requires by default on
//! recent Windows Server releases.

use super::ldif::{self, Entry};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};

/// LDAP_SERVER_SD_FLAGS_OID with value DACL_SECURITY_INFORMATION, BER
/// `SEQUENCE { INTEGER 4 }`. Without it, a non-admin reading
/// nTSecurityDescriptor gets nothing back.
const SD_FLAGS_DACL: &str = "1.2.840.113556.1.4.801=::MAMCAQQ=";

#[derive(Debug, Clone, Copy)]
pub enum Scope {
    Base,
    One,
    Sub,
}

impl Scope {
    fn arg(self) -> &'static str {
        match self {
            Scope::Base => "base",
            Scope::One => "one",
            Scope::Sub => "sub",
        }
    }
}

pub struct Ldap<'a> {
    pub sys: &'a Sys,
    pub server: String,
    pub ccache: String,
    pub timeout_secs: u64,
}

impl<'a> Ldap<'a> {
    pub fn search(&self, base: &str, scope: Scope, filter: &str, attrs: &[&str]) -> Result<Vec<Entry>> {
        self.search_inner(base, scope, filter, attrs, false)
    }

    /// Search that also returns `nTSecurityDescriptor` (DACL only).
    pub fn search_with_sd(&self, base: &str, scope: Scope, filter: &str, attrs: &[&str]) -> Result<Vec<Entry>> {
        self.search_inner(base, scope, filter, attrs, true)
    }

    fn search_inner(&self, base: &str, scope: Scope, filter: &str, attrs: &[&str], sd: bool) -> Result<Vec<Entry>> {
        let t = self.timeout_secs.to_string();
        let mut cmd = Cmd::new("ldapsearch")
            .args(["-LLL", "-o", "ldif-wrap=no", "-o", &format!("nettimeout={t}"), "-l", &t, "-Q", "-N", "-Y", "GSSAPI"])
            .args(["-H", &format!("ldap://{}", self.server), "-b", base, "-s", scope.arg()])
            .env("KRB5CCNAME", &self.ccache)
            .timeout_secs(self.timeout_secs + 10);
        if sd {
            cmd = cmd.args(["-E", SD_FLAGS_DACL]);
        }
        cmd = cmd.arg(filter).args(attrs.iter().copied());
        let out = self.sys.query(cmd)?;
        match out.code {
            0 => ldif::parse(&out.stdout),
            32 => Ok(Vec::new()), // noSuchObject
            _ => bail!("LDAP search of {base} on {} failed: {}", self.server, out.error_text()),
        }
    }

    pub fn base(&self, dn: &str, attrs: &[&str]) -> Result<Option<Entry>> {
        Ok(self.search(dn, Scope::Base, "(objectClass=*)", attrs)?.into_iter().next())
    }
}
