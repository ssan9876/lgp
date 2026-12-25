//! Parsing of the `gPLink` and `gPOptions` attributes of a Site, Domain or OU.
//!
//! ```text
//! gPLink = [LDAP://cn={GUID},cn=policies,cn=system,DC=corp,DC=example,DC=com;0][LDAP://...;2]
//! ```
//!
//! Options: bit 0 = link disabled, bit 1 = enforced. Links are listed in
//! increasing order of precedence: the last link in the string is "Link Order 1"
//! in GPMC and is applied last (it wins). This matches Samba's gpclass.

use crate::gpo::normalize_guid;
use serde::{Deserialize, Serialize};

pub const LINK_DISABLED: u32 = 0x1;
pub const LINK_ENFORCED: u32 = 0x2;
/// `gPOptions` bit: Block Inheritance.
pub const GPOPTIONS_BLOCK_INHERITANCE: u32 = 0x1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpLink {
    /// DN of the groupPolicyContainer object.
    pub gpo_dn: String,
    /// `{GUID}` in upper case.
    pub guid: String,
    pub options: u32,
}

impl GpLink {
    pub fn disabled(&self) -> bool {
        self.options & LINK_DISABLED != 0
    }
    pub fn enforced(&self) -> bool {
        self.options & LINK_ENFORCED != 0
    }
}

/// Parses a `gPLink` value. Malformed segments are skipped.
pub fn parse_gplink(value: &str) -> Vec<GpLink> {
    let mut links = Vec::new();
    for seg in value.split(']') {
        let seg = seg.trim().trim_start_matches('[');
        if seg.is_empty() {
            continue;
        }
        let Some((path, opts)) = seg.rsplit_once(';') else { continue };
        let dn = match path.get(..7) {
            Some(p) if p.eq_ignore_ascii_case("LDAP://") => &path[7..],
            _ => path,
        };
        let Some(guid) = guid_from_gpo_dn(dn) else { continue };
        links.push(GpLink { gpo_dn: dn.to_owned(), guid, options: opts.trim().parse().unwrap_or(0) });
    }
    links
}

/// Extracts `{GUID}` from `cn={GUID},cn=policies,...`: any name in braces, so that
/// the caller can say which link it ignores ([`crate::gpo::is_guid`]).
pub fn guid_from_gpo_dn(dn: &str) -> Option<String> {
    let first = dn.split(',').next()?;
    let (attr, val) = first.split_once('=')?;
    if !attr.trim().eq_ignore_ascii_case("cn") {
        return None;
    }
    let val = val.trim();
    if val.starts_with('{') && val.ends_with('}') {
        Some(normalize_guid(val))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_links_and_options() {
        let v = "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=example,DC=com;0]\
                 [LDAP://CN={6ac1786c-016f-11d2-945f-00c04fb984f9},CN=Policies,CN=System,DC=corp,DC=example,DC=com;3]";
        let l = parse_gplink(v);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].guid, "{31B2F340-016D-11D2-945F-00C04FB984F9}");
        assert!(!l[0].disabled() && !l[0].enforced());
        assert_eq!(l[1].guid, "{6AC1786C-016F-11D2-945F-00C04FB984F9}");
        assert!(l[1].disabled() && l[1].enforced());
        assert!(l[1].gpo_dn.starts_with("CN={6ac1786c"));
    }

    #[test]
    fn tolerates_garbage() {
        assert!(parse_gplink("").is_empty());
        assert!(parse_gplink(" ").is_empty());
        assert_eq!(parse_gplink("[LDAP://cn=notaguid,cn=x;0][LDAP://cn={A},cn=x;2]").len(), 1);
    }
}
