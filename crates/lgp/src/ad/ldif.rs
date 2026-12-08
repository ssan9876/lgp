//! Minimal LDIF parser for `ldapsearch -LLL -o ldif-wrap=no` output.

use anyhow::{bail, Result};
use base64::Engine;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    pub dn: String,
    /// Attribute names are lower-cased; options (`;range=...`) are dropped.
    pub attrs: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn first(&self, attr: &str) -> Option<&[u8]> {
        self.attrs.get(&attr.to_ascii_lowercase())?.first().map(Vec::as_slice)
    }

    pub fn str(&self, attr: &str) -> Option<String> {
        self.first(attr).map(|b| String::from_utf8_lossy(b).into_owned())
    }

    pub fn u32(&self, attr: &str) -> Option<u32> {
        // Some attributes (gPOptions, flags) can come back signed.
        let s = self.str(attr)?;
        s.trim().parse::<u32>().ok().or_else(|| s.trim().parse::<i64>().ok().map(|v| v as u32))
    }

    pub fn all(&self, attr: &str) -> &[Vec<u8>] {
        self.attrs.get(&attr.to_ascii_lowercase()).map(Vec::as_slice).unwrap_or(&[])
    }
}

pub fn parse(text: &str) -> Result<Vec<Entry>> {
    // Unfold continuation lines (a line starting with one space continues the previous one).
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(cont) = raw.strip_prefix(' ') {
            if let Some(last) = lines.last_mut() {
                last.push_str(cont);
                continue;
            }
        }
        lines.push(raw.to_owned());
    }

    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    for line in lines {
        if line.is_empty() {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some(colon) = line.find(':') else { bail!("malformed LDIF line: {line}") };
        let name = line[..colon].split(';').next().unwrap_or_default().to_ascii_lowercase();
        let rest = &line[colon + 1..];
        let value: Vec<u8> = if let Some(b64) = rest.strip_prefix(':') {
            base64::engine::general_purpose::STANDARD.decode(b64.trim())?
        } else if rest.starts_with('<') {
            continue; // URL values are not produced by ldapsearch
        } else {
            rest.strip_prefix(' ').unwrap_or(rest).as_bytes().to_vec()
        };
        if name == "dn" {
            if let Some(e) = cur.take() {
                out.push(e);
            }
            cur = Some(Entry { dn: String::from_utf8_lossy(&value).into_owned(), attrs: BTreeMap::new() });
        } else if let Some(e) = cur.as_mut() {
            e.attrs.entry(name).or_default().push(value);
        }
    }
    if let Some(e) = cur {
        out.push(e);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entries_base64_and_multivalue() {
        let t = "dn: CN=LINUX01,OU=Servers,DC=corp,DC=com\nobjectSid:: AQEAAAAAAAEAAAAA\ntokenGroups:: AQEAAAAAAAUL\n AAAA\ntokenGroups:: AQEAAAAAAAEAAAAA\n\n\
                 # refldap://x\ndn:: Q049w6lsw6ksREM9Y29ycA==\ngPLink: [LDAP://cn={A},cn=x;0]\ngPOptions: 1\n";
        let e = parse(t).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].dn, "CN=LINUX01,OU=Servers,DC=corp,DC=com");
        assert_eq!(e[0].all("tokengroups").len(), 2);
        assert_eq!(e[0].first("objectSid").unwrap(), &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(e[1].dn, "CN=élé,DC=corp");
        assert_eq!(e[1].u32("gpoptions"), Some(1));
        assert_eq!(e[1].str("GPLINK").as_deref(), Some("[LDAP://cn={A},cn=x;0]"));
    }
}
