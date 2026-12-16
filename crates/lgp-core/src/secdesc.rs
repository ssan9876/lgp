//! Security filtering: does a principal hold the "Apply Group Policy" right on
//! a GPO? Evaluated from the GPO's binary `nTSecurityDescriptor` (self-relative
//! SECURITY_DESCRIPTOR, MS-DTYP 2.4.6) against the principal's token SIDs.

use crate::sid::Sid;

/// The "Apply Group Policy" extended right.
pub const APPLY_GROUP_POLICY: &str = "edacfd8f-ffb3-11d1-b41d-00a0c968f939";

const ACCESS_ALLOWED_ACE: u8 = 0x00;
const ACCESS_DENIED_ACE: u8 = 0x01;
const ACCESS_ALLOWED_OBJECT_ACE: u8 = 0x05;
const ACCESS_DENIED_OBJECT_ACE: u8 = 0x06;
const INHERIT_ONLY_ACE: u8 = 0x08;
const ACE_OBJECT_TYPE_PRESENT: u32 = 0x1;
const ACE_INHERITED_OBJECT_TYPE_PRESENT: u32 = 0x2;
const ADS_RIGHT_DS_CONTROL_ACCESS: u32 = 0x0000_0100;
const GENERIC_ALL: u32 = 0x1000_0000;
const SE_DACL_PRESENT: u16 = 0x0004;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("malformed security descriptor")]
pub struct SdError;

/// Converts `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` to its 16-byte wire form
/// (first three fields little-endian); `None` unless it is 32 hex digits, with
/// or without braces and dashes.
pub fn guid_to_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.trim_matches(|c| c == '{' || c == '}').chars().filter(|c| *c != '-').collect();
    // Hex digits only: a multi-byte character would split the pairs below mid-character, and
    // from_str_radix would take a '+' sign.
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut raw = [0u8; 16];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    let mut out = raw;
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    Some(out)
}

fn u16_at(b: &[u8], o: usize) -> Result<u16, SdError> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).ok_or(SdError)
}

fn u32_at(b: &[u8], o: usize) -> Result<u32, SdError> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).ok_or(SdError)
}

/// Returns whether any of `sids` is granted the control-access right `right`
/// (an extended-right GUID) by the DACL. ACEs are evaluated in order and the
/// first one that matches decides, as Windows does for canonical DACLs.
pub fn has_control_access(sd: &[u8], sids: &[Sid], right: &[u8; 16]) -> Result<bool, SdError> {
    let control = u16_at(sd, 2)?;
    let dacl_off = u32_at(sd, 16)? as usize;
    if control & SE_DACL_PRESENT == 0 || dacl_off == 0 {
        return Ok(true); // NULL DACL: everyone has every right
    }
    let ace_count = u16_at(sd, dacl_off + 4)? as usize;
    let mut p = dacl_off + 8;
    for _ in 0..ace_count {
        let ace_type = *sd.get(p).ok_or(SdError)?;
        let flags = *sd.get(p + 1).ok_or(SdError)?;
        let size = u16_at(sd, p + 2)? as usize;
        if size < 4 {
            return Err(SdError);
        }
        let body = sd.get(p + 4..p + size).ok_or(SdError)?;
        p += size;
        if flags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        let (allow, applies, sid_bytes) = match ace_type {
            ACCESS_ALLOWED_ACE | ACCESS_DENIED_ACE => {
                let mask = u32_at(body, 0)?;
                (ace_type == ACCESS_ALLOWED_ACE, mask & (ADS_RIGHT_DS_CONTROL_ACCESS | GENERIC_ALL) != 0, body.get(4..).ok_or(SdError)?)
            }
            ACCESS_ALLOWED_OBJECT_ACE | ACCESS_DENIED_OBJECT_ACE => {
                let mask = u32_at(body, 0)?;
                let oflags = u32_at(body, 4)?;
                let mut o = 8;
                let mut object_type = None;
                if oflags & ACE_OBJECT_TYPE_PRESENT != 0 {
                    object_type = Some(body.get(o..o + 16).ok_or(SdError)?);
                    o += 16;
                }
                if oflags & ACE_INHERITED_OBJECT_TYPE_PRESENT != 0 {
                    o += 16;
                }
                let right_matches = object_type.is_none_or(|t| t == right.as_slice());
                (ace_type == ACCESS_ALLOWED_OBJECT_ACE, right_matches && mask & (ADS_RIGHT_DS_CONTROL_ACCESS | GENERIC_ALL) != 0, body.get(o..).ok_or(SdError)?)
            }
            _ => continue,
        };
        if !applies {
            continue;
        }
        let (sid, _) = Sid::from_bytes(sid_bytes).map_err(|_| SdError)?;
        if sids.contains(&sid) {
            return Ok(allow);
        }
    }
    Ok(false)
}

/// Convenience wrapper for the "Apply Group Policy" right.
pub fn can_apply_group_policy(sd: &[u8], sids: &[Sid]) -> Result<bool, SdError> {
    let right = guid_to_bytes(APPLY_GROUP_POLICY).expect("constant GUID");
    has_control_access(sd, sids, &right)
}

/// Test/fixture helper: builds a self-relative SD whose DACL holds the given
/// object ACEs `(allow, sid, right_guid)`.
pub fn build_sd(aces: &[(bool, &Sid, Option<&str>)]) -> Vec<u8> {
    let mut ace_bytes = Vec::new();
    for (allow, sid, guid) in aces {
        let mut body = ADS_RIGHT_DS_CONTROL_ACCESS.to_le_bytes().to_vec();
        match guid {
            Some(g) => {
                body.extend(ACE_OBJECT_TYPE_PRESENT.to_le_bytes());
                body.extend(guid_to_bytes(g).expect("valid GUID"));
            }
            None => body.extend(0u32.to_le_bytes()),
        }
        body.extend(sid.to_bytes());
        let ty = if *allow { ACCESS_ALLOWED_OBJECT_ACE } else { ACCESS_DENIED_OBJECT_ACE };
        ace_bytes.push(ty);
        ace_bytes.push(0);
        ace_bytes.extend(((body.len() + 4) as u16).to_le_bytes());
        ace_bytes.extend(body);
    }
    let mut sd = vec![1u8, 0];
    sd.extend((SE_DACL_PRESENT | 0x8000).to_le_bytes()); // DACL present, self-relative
    sd.extend(0u32.to_le_bytes()); // owner
    sd.extend(0u32.to_le_bytes()); // group
    sd.extend(0u32.to_le_bytes()); // sacl
    sd.extend(20u32.to_le_bytes()); // dacl
    sd.extend([4u8, 0]);
    sd.extend(((ace_bytes.len() + 8) as u16).to_le_bytes());
    sd.extend((aces.len() as u16).to_le_bytes());
    sd.extend([0u8, 0]);
    sd.extend(ace_bytes);
    sd
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sid::{AUTHENTICATED_USERS, EVERYONE};

    #[test]
    fn guid_wire_format() {
        let b = guid_to_bytes(APPLY_GROUP_POLICY).unwrap();
        assert_eq!(b, [0x8f, 0xfd, 0xac, 0xed, 0xb3, 0xff, 0xd1, 0x11, 0xb4, 0x1d, 0x00, 0xa0, 0xc9, 0x68, 0xf9, 0x39]);
    }

    /// harden-fuzz AC3. Found by the secdesc fuzz target: 32 bytes of text with a multi-byte
    /// character panicked on a slice inside it. Text that is not 32 hex digits
    /// is not a GUID.
    #[test]
    fn fuzz_regression_guid_with_non_ascii_text() {
        let euro = format!("0\u{20ac}{}", "a".repeat(28));
        assert_eq!(euro.len(), 32);
        assert_eq!(guid_to_bytes(&euro), None);
        let crash = [0xff, 0xff, 0xfe, 0, 0, 0x14, 0, 0xfa, 0xff, 0, 0x14, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0];
        assert_eq!(guid_to_bytes(&String::from_utf8_lossy(&crash)), None);
        assert_eq!(guid_to_bytes("+dacfd8f-ffb3-11d1-b41d-00a0c968f939"), None, "a sign is not a hex digit");
        assert!(guid_to_bytes("{EDACFD8F-FFB3-11D1-B41D-00A0C968F939}").is_some());
    }

    #[test]
    fn default_authenticated_users_filter() {
        let au = Sid::well_known(AUTHENTICATED_USERS);
        let sd = build_sd(&[(true, &au, Some(APPLY_GROUP_POLICY))]);
        assert!(can_apply_group_policy(&sd, &[Sid::well_known(EVERYONE), au.clone()]).unwrap());
        assert!(!can_apply_group_policy(&sd, &[Sid::well_known(EVERYONE)]).unwrap());
    }

    #[test]
    fn deny_wins_when_first_and_other_rights_ignored() {
        let grp: Sid = "S-1-5-21-1-2-3-1105".parse().unwrap();
        let au = Sid::well_known(AUTHENTICATED_USERS);
        let other_right = "bf967aba-0de6-11d0-a285-00aa003049e2";
        let sd = build_sd(&[(false, &grp, Some(APPLY_GROUP_POLICY)), (true, &au, Some(other_right)), (true, &au, Some(APPLY_GROUP_POLICY))]);
        assert!(!can_apply_group_policy(&sd, &[au.clone(), grp]).unwrap());
        assert!(can_apply_group_policy(&sd, &[au]).unwrap());
    }

    #[test]
    fn ace_without_object_type_grants_all_extended_rights() {
        let au = Sid::well_known(AUTHENTICATED_USERS);
        let sd = build_sd(&[(true, &au, None)]);
        assert!(can_apply_group_policy(&sd, &[au]).unwrap());
    }

    #[test]
    fn truncated_is_an_error() {
        let au = Sid::well_known(AUTHENTICATED_USERS);
        let mut sd = build_sd(&[(true, &au, None)]);
        sd.truncate(sd.len() - 4);
        assert_eq!(can_apply_group_policy(&sd, &[au]), Err(SdError));
    }
}
