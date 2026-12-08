//! The Group Policy Object model, as read from a groupPolicyContainer object.

use serde::{Deserialize, Serialize};

/// Computer ("Machine") or User configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Machine,
    User,
}

impl Scope {
    /// Folder name inside a GPO's SYSVOL directory.
    pub fn folder(self) -> &'static str {
        match self {
            Scope::Machine => "Machine",
            Scope::User => "User",
        }
    }
}

/// GPO `flags`: user configuration disabled.
pub const FLAG_USER_DISABLED: u32 = 0x1;
/// GPO `flags`: computer configuration disabled.
pub const FLAG_MACHINE_DISABLED: u32 = 0x2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Gpo {
    /// `{GUID}` in upper case.
    pub guid: String,
    pub dn: String,
    pub display_name: String,
    /// `\\corp.example.com\SysVol\corp.example.com\Policies\{GUID}`
    pub file_sys_path: String,
    /// `versionNumber`: user version in the high 16 bits, computer in the low.
    pub version: u32,
    pub flags: u32,
    #[serde(skip)]
    pub security_descriptor: Option<Vec<u8>>,
    pub machine_extensions: String,
    pub user_extensions: String,
    /// `gPCWQLFilter`: `[corp.example.com;{ID};0]`
    pub wmi_filter: Option<String>,
}

impl Gpo {
    pub fn scope_version(&self, scope: Scope) -> u32 {
        match scope {
            Scope::Machine => self.version & 0xFFFF,
            Scope::User => self.version >> 16,
        }
    }

    pub fn scope_disabled(&self, scope: Scope) -> bool {
        match scope {
            Scope::Machine => self.flags & FLAG_MACHINE_DISABLED != 0,
            Scope::User => self.flags & FLAG_USER_DISABLED != 0,
        }
    }

    /// Display name, or the GUID when the name is unknown.
    pub fn name(&self) -> &str {
        if self.display_name.is_empty() {
            &self.guid
        } else {
            &self.display_name
        }
    }
}

/// Canonical `{GUID}` form: braces, upper case.
pub fn normalize_guid(s: &str) -> String {
    format!("{{{}}}", s.trim().trim_matches(|c| c == '{' || c == '}').to_ascii_uppercase())
}

/// Extracts the msWMI-ID from a `gPCWQLFilter` value: `[domain;{ID};0]`.
pub fn wmi_filter_id(value: &str) -> Option<String> {
    let inner = value.trim().trim_start_matches('[').trim_end_matches(']');
    let id = inner.split(';').nth(1)?.trim();
    (!id.is_empty()).then(|| normalize_guid(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_flags() {
        let g = Gpo { version: (3 << 16) | 7, flags: FLAG_USER_DISABLED, ..Default::default() };
        assert_eq!(g.scope_version(Scope::Machine), 7);
        assert_eq!(g.scope_version(Scope::User), 3);
        assert!(g.scope_disabled(Scope::User));
        assert!(!g.scope_disabled(Scope::Machine));
    }

    #[test]
    fn guid_and_wmi_ids() {
        assert_eq!(normalize_guid("abc-1"), "{ABC-1}");
        assert_eq!(wmi_filter_id("[corp.example.com;{a1b2};0]").as_deref(), Some("{A1B2}"));
        assert_eq!(wmi_filter_id(""), None);
    }
}
