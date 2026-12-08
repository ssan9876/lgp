//! Reader and writer for `Registry.pol` ("PReg") files, MS-GPREG 2.2.1.
//!
//! GPMC stores every Administrative Template setting of a GPO in
//! `<GPO>\Machine\Registry.pol` and `<GPO>\User\Registry.pol`:
//!
//! ```text
//! header: "PReg" + version 1 (u32 LE)
//! entry:  [key;value;type;size;data]
//! ```
//!
//! The delimiters, the key and the value name are UTF-16LE; key and value name
//! are NUL-terminated; `type` and `size` are u32 LE; `data` is raw bytes.

use serde::{Deserialize, Serialize};

pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_DWORD_BIG_ENDIAN: u32 = 5;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

const SIGNATURE: &[u8; 4] = b"PReg";
const VERSION: u32 = 1;
const OPEN: u16 = b'[' as u16;
const CLOSE: u16 = b']' as u16;
const SEMI: u16 = b';' as u16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolError {
    #[error("not a Registry.pol file (missing PReg signature)")]
    BadSignature,
    #[error("unsupported Registry.pol version {0}")]
    BadVersion(u32),
    #[error("malformed Registry.pol near byte {0}")]
    Malformed(usize),
}

/// One raw `[key;value;type;size;data]` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolEntry {
    pub key: String,
    pub value_name: String,
    pub value_type: u32,
    pub data: Vec<u8>,
}

impl PolEntry {
    pub fn new(key: impl Into<String>, value_name: impl Into<String>, value: &RegValue) -> Self {
        let (value_type, data) = value.encode();
        Self { key: key.into(), value_name: value_name.into(), value_type, data }
    }

    /// The marker GPMC writes when a policy is Disabled: delete one value.
    pub fn delete_value(key: impl Into<String>, name: &str) -> Self {
        Self { key: key.into(), value_name: format!("**del.{name}"), value_type: REG_SZ, data: utf16z(" ") }
    }

    /// The marker GPMC writes before list contents: delete every value in the key.
    pub fn delete_all_values(key: impl Into<String>) -> Self {
        Self { key: key.into(), value_name: "**delvals.".into(), value_type: REG_SZ, data: utf16z(" ") }
    }

    pub fn value(&self) -> RegValue {
        RegValue::decode(self.value_type, &self.data)
    }
}

/// A decoded registry value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum RegValue {
    None,
    String(String),
    ExpandString(String),
    Binary(Vec<u8>),
    Dword(u32),
    Qword(u64),
    MultiString(Vec<String>),
}

impl RegValue {
    pub fn decode(value_type: u32, data: &[u8]) -> RegValue {
        match value_type {
            REG_SZ => RegValue::String(utf16_to_string(data)),
            REG_EXPAND_SZ => RegValue::ExpandString(utf16_to_string(data)),
            REG_DWORD => RegValue::Dword(u32::from_le_bytes(pad::<4>(data))),
            REG_DWORD_BIG_ENDIAN => RegValue::Dword(u32::from_be_bytes(pad::<4>(data))),
            REG_QWORD => RegValue::Qword(u64::from_le_bytes(pad::<8>(data))),
            REG_MULTI_SZ => RegValue::MultiString(
                utf16_units(data)
                    .split(|&u| u == 0)
                    .map(String::from_utf16_lossy)
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
            REG_NONE if data.is_empty() => RegValue::None,
            _ => RegValue::Binary(data.to_vec()),
        }
    }

    pub fn encode(&self) -> (u32, Vec<u8>) {
        match self {
            RegValue::None => (REG_NONE, Vec::new()),
            RegValue::String(s) => (REG_SZ, utf16z(s)),
            RegValue::ExpandString(s) => (REG_EXPAND_SZ, utf16z(s)),
            RegValue::Binary(b) => (REG_BINARY, b.clone()),
            RegValue::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
            RegValue::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
            RegValue::MultiString(items) => {
                let mut out = Vec::new();
                for s in items {
                    out.extend(utf16z(s));
                }
                out.extend([0, 0]);
                (REG_MULTI_SZ, out)
            }
        }
    }

    /// Numeric view: DWORD/QWORD as-is, strings parsed if numeric.
    pub fn as_u32(&self) -> Option<u32> {
        match self {
            RegValue::Dword(v) => Some(*v),
            RegValue::Qword(v) => u32::try_from(*v).ok(),
            RegValue::String(s) | RegValue::ExpandString(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    /// String view: strings as-is, numbers formatted.
    pub fn as_string(&self) -> Option<String> {
        match self {
            RegValue::String(s) | RegValue::ExpandString(s) => Some(s.clone()),
            RegValue::Dword(v) => Some(v.to_string()),
            RegValue::Qword(v) => Some(v.to_string()),
            RegValue::MultiString(v) => Some(v.join("\n")),
            _ => None,
        }
    }

    /// Line view: REG_MULTI_SZ items, or a string split into lines.
    pub fn as_lines(&self) -> Vec<String> {
        match self {
            RegValue::MultiString(v) => v.clone(),
            other => other
                .as_string()
                .map(|s| s.lines().map(str::to_owned).collect())
                .unwrap_or_default(),
        }
    }

    /// Short human-readable rendering for reports.
    pub fn display(&self) -> String {
        match self {
            RegValue::None => "(none)".into(),
            RegValue::Binary(b) => format!("<{} bytes>", b.len()),
            RegValue::MultiString(v) => v.join(" | "),
            other => other.as_string().unwrap_or_default(),
        }
    }
}

/// Parses a complete `Registry.pol` file.
pub fn parse(bytes: &[u8]) -> Result<Vec<PolEntry>, PolError> {
    if bytes.len() < 8 || &bytes[0..4] != SIGNATURE {
        return Err(PolError::BadSignature);
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != VERSION {
        return Err(PolError::BadVersion(version));
    }
    let mut r = Reader { b: bytes, pos: 8 };
    let mut out = Vec::new();
    while r.pos + 2 <= bytes.len() {
        let start = r.pos;
        let c = r.u16()?;
        if c == 0 {
            // Some writers pad the end of the file with NULs.
            continue;
        }
        if c != OPEN {
            return Err(PolError::Malformed(start));
        }
        let key = r.string()?;
        r.expect(SEMI)?;
        let value_name = r.string()?;
        r.expect(SEMI)?;
        let value_type = r.u32()?;
        r.expect(SEMI)?;
        let size = r.u32()? as usize;
        r.expect(SEMI)?;
        let data = r.bytes(size)?.to_vec();
        r.expect(CLOSE)?;
        out.push(PolEntry { key, value_name, value_type, data });
    }
    Ok(out)
}

/// Serializes entries as a `Registry.pol` file.
pub fn write(entries: &[PolEntry]) -> Vec<u8> {
    let mut o = SIGNATURE.to_vec();
    o.extend(VERSION.to_le_bytes());
    for e in entries {
        o.extend(OPEN.to_le_bytes());
        o.extend(utf16z(&e.key));
        o.extend(SEMI.to_le_bytes());
        o.extend(utf16z(&e.value_name));
        o.extend(SEMI.to_le_bytes());
        o.extend(e.value_type.to_le_bytes());
        o.extend(SEMI.to_le_bytes());
        o.extend((e.data.len() as u32).to_le_bytes());
        o.extend(SEMI.to_le_bytes());
        o.extend(&e.data);
        o.extend(CLOSE.to_le_bytes());
    }
    o
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u16(&mut self) -> Result<u16, PolError> {
        let s = self.bytes(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, PolError> {
        let s = self.bytes(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], PolError> {
        let end = self.pos.checked_add(n).ok_or(PolError::Malformed(self.pos))?;
        if end > self.b.len() {
            return Err(PolError::Malformed(self.pos));
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn expect(&mut self, c: u16) -> Result<(), PolError> {
        let at = self.pos;
        if self.u16()? == c {
            Ok(())
        } else {
            Err(PolError::Malformed(at))
        }
    }

    /// A UTF-16 string terminated by NUL (consumed) or by `;` (left in place,
    /// for writers that omit the terminator).
    fn string(&mut self) -> Result<String, PolError> {
        let mut units = Vec::new();
        loop {
            let u = self.u16()?;
            if u == 0 {
                break;
            }
            if u == SEMI {
                self.pos -= 2;
                break;
            }
            units.push(u);
        }
        Ok(String::from_utf16_lossy(&units))
    }
}

fn pad<const N: usize>(data: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let n = data.len().min(N);
    out[..n].copy_from_slice(&data[..n]);
    out
}

fn utf16_units(data: &[u8]) -> Vec<u16> {
    data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
}

/// Decodes UTF-16LE bytes, dropping trailing NULs.
pub fn utf16_to_string(data: &[u8]) -> String {
    let mut units = utf16_units(data);
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

/// Encodes a string as NUL-terminated UTF-16LE.
pub fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_value_types() {
        let entries = vec![
            PolEntry::new(r"Software\Policies\LinuxGP\SSH", "SshPermitRootLogin", &RegValue::Dword(1)),
            PolEntry::new(r"Software\Policies\LinuxGP\SSH", "Mode", &RegValue::String("no".into())),
            PolEntry::new(r"Software\X", "Path", &RegValue::ExpandString("%HOME%".into())),
            PolEntry::new(r"Software\X", "Lines", &RegValue::MultiString(vec!["a".into(), "b c".into()])),
            PolEntry::new(r"Software\X", "Big", &RegValue::Qword(1 << 40)),
            PolEntry::delete_value(r"Software\X", "Old"),
            PolEntry::delete_all_values(r"Software\X\List"),
        ];
        let bytes = write(&entries);
        assert_eq!(&bytes[..4], b"PReg");
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed, entries);
        assert_eq!(parsed[0].value(), RegValue::Dword(1));
        assert_eq!(parsed[3].value(), RegValue::MultiString(vec!["a".into(), "b c".into()]));
        assert_eq!(parsed[4].value(), RegValue::Qword(1 << 40));
    }

    #[test]
    fn parses_hand_built_bytes() {
        // [Software\A;V;REG_DWORD;4;0x2A]
        let mut b = b"PReg".to_vec();
        b.extend(1u32.to_le_bytes());
        b.extend(utf16z("[").split_at(2).0);
        b.extend(utf16z(r"Software\A"));
        b.extend(utf16z(";").split_at(2).0);
        b.extend(utf16z("V"));
        b.extend(utf16z(";").split_at(2).0);
        b.extend(4u32.to_le_bytes());
        b.extend(utf16z(";").split_at(2).0);
        b.extend(4u32.to_le_bytes());
        b.extend(utf16z(";").split_at(2).0);
        b.extend(42u32.to_le_bytes());
        b.extend(utf16z("]").split_at(2).0);
        let e = parse(&b).unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].key, r"Software\A");
        assert_eq!(e[0].value(), RegValue::Dword(42));
    }

    #[test]
    fn empty_file_and_errors() {
        let mut b = b"PReg".to_vec();
        b.extend(1u32.to_le_bytes());
        assert!(parse(&b).unwrap().is_empty());
        assert_eq!(parse(b"nope1234"), Err(PolError::BadSignature));
        let mut v2 = b"PReg".to_vec();
        v2.extend(2u32.to_le_bytes());
        assert_eq!(parse(&v2), Err(PolError::BadVersion(2)));
        let mut trunc = write(&[PolEntry::new("K", "V", &RegValue::Dword(1))]);
        trunc.truncate(trunc.len() - 3);
        assert!(matches!(parse(&trunc), Err(PolError::Malformed(_))));
    }

    #[test]
    fn value_views() {
        assert_eq!(RegValue::String(" 42 ".into()).as_u32(), Some(42));
        assert_eq!(RegValue::Dword(7).as_string().as_deref(), Some("7"));
        assert_eq!(RegValue::String("a\nb".into()).as_lines(), vec!["a", "b"]);
    }
}
