//! Windows security identifiers (binary and `S-1-...` string forms).

use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid {
    pub revision: u8,
    pub authority: u64,
    pub sub_authorities: Vec<u32>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SidError {
    #[error("truncated SID")]
    Truncated,
    #[error("invalid SID string {0:?}")]
    BadString(String),
}

/// Everyone.
pub const EVERYONE: &str = "S-1-1-0";
/// Authenticated Users.
pub const AUTHENTICATED_USERS: &str = "S-1-5-11";
/// This Organization.
pub const THIS_ORGANIZATION: &str = "S-1-5-15";

impl Sid {
    /// Parses a binary SID, returning it and the number of bytes consumed.
    pub fn from_bytes(b: &[u8]) -> Result<(Sid, usize), SidError> {
        if b.len() < 8 {
            return Err(SidError::Truncated);
        }
        let count = b[1] as usize;
        let len = 8 + 4 * count;
        if b.len() < len {
            return Err(SidError::Truncated);
        }
        let mut authority = 0u64;
        for &x in &b[2..8] {
            authority = (authority << 8) | x as u64;
        }
        let sub_authorities = (0..count)
            .map(|i| {
                let o = 8 + 4 * i;
                u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
            })
            .collect();
        Ok((Sid { revision: b[0], authority, sub_authorities }, len))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.revision, self.sub_authorities.len() as u8];
        out.extend(&self.authority.to_be_bytes()[2..8]);
        for s in &self.sub_authorities {
            out.extend(s.to_le_bytes());
        }
        out
    }

    /// The SID of the same domain with a different final RID.
    pub fn with_rid(&self, rid: u32) -> Sid {
        let mut s = self.clone();
        if let Some(last) = s.sub_authorities.last_mut() {
            *last = rid;
        }
        s
    }

    pub fn well_known(s: &str) -> Sid {
        s.parse().expect("valid well-known SID")
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}-", self.revision)?;
        if self.authority >= 1 << 32 {
            write!(f, "0x{:012X}", self.authority)?;
        } else {
            write!(f, "{}", self.authority)?;
        }
        for s in &self.sub_authorities {
            write!(f, "-{s}")?;
        }
        Ok(())
    }
}

impl FromStr for Sid {
    type Err = SidError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || SidError::BadString(s.to_owned());
        let mut parts = s.trim().split('-');
        if !parts.next().is_some_and(|p| p.eq_ignore_ascii_case("S")) {
            return Err(bad());
        }
        let revision = parts.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let auth = parts.next().ok_or_else(bad)?;
        let authority = match auth.strip_prefix("0x").or_else(|| auth.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).map_err(|_| bad())?,
            None => auth.parse().map_err(|_| bad())?,
        };
        let sub_authorities = parts.map(|p| p.parse().map_err(|_| bad())).collect::<Result<Vec<u32>, _>>()?;
        Ok(Sid { revision, authority, sub_authorities })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_and_string_roundtrip() {
        let s: Sid = "S-1-5-21-1004336348-1177238915-682003330-512".parse().unwrap();
        let b = s.to_bytes();
        assert_eq!(b.len(), 8 + 4 * 5);
        let (p, n) = Sid::from_bytes(&b).unwrap();
        assert_eq!(n, b.len());
        assert_eq!(p, s);
        assert_eq!(p.to_string(), "S-1-5-21-1004336348-1177238915-682003330-512");
        assert_eq!(s.with_rid(515).to_string(), "S-1-5-21-1004336348-1177238915-682003330-515");
    }

    #[test]
    fn well_known_and_errors() {
        assert_eq!(Sid::well_known(EVERYONE).to_bytes(), vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert!("X-1-5".parse::<Sid>().is_err());
        assert_eq!(Sid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]), Err(SidError::Truncated));
    }
}
