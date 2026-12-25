//! Reading the INI files Windows tools leave in SYSVOL (`GPT.INI`,
//! `scripts.ini`). They may be UTF-16LE (with or without BOM) or 8-bit.

use std::collections::HashMap;

/// Decodes text written by Windows tools.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return crate::regpol::utf16_to_string(rest);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    // UTF-16LE without BOM: ASCII text has every odd byte zero.
    if bytes.len() >= 4 && bytes.len() % 2 == 0 && bytes.iter().skip(1).step_by(2).take(16).all(|&b| b == 0) {
        return crate::regpol::utf16_to_string(bytes);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(), // Latin-1
    }
}

/// A parsed INI file; section and key lookups are case-insensitive and keep file order.
#[derive(Debug, Default, Clone)]
pub struct Ini {
    pub sections: Vec<(String, Vec<(String, String)>)>,
}

impl Ini {
    pub fn parse(text: &str) -> Ini {
        let mut ini = Ini::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                ini.sections.push((line[1..line.len() - 1].trim().to_owned(), Vec::new()));
            } else if let Some((k, v)) = line.split_once('=') {
                if ini.sections.is_empty() {
                    ini.sections.push((String::new(), Vec::new()));
                }
                ini.sections.last_mut().unwrap().1.push((k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        ini
    }

    pub fn from_bytes(bytes: &[u8]) -> Ini {
        Self::parse(&decode_text(bytes))
    }

    pub fn section(&self, name: &str) -> Option<&[(String, String)]> {
        self.sections.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_slice())
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.section(section)?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }
}

/// One entry of `scripts.ini` (`0CmdLine=`, `0Parameters=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEntry {
    pub cmd_line: String,
    pub parameters: String,
}

/// The scripts listed in one section (`Startup`, `Shutdown`, `Logon`, `Logoff`), in order.
pub fn scripts_in(ini: &Ini, section: &str) -> Vec<ScriptEntry> {
    let Some(entries) = ini.section(section) else { return Vec::new() };
    // By key, once: the file may list any number of scripts. The first of a repeated key counts.
    let mut by_key: HashMap<String, &str> = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        by_key.entry(k.to_ascii_lowercase()).or_insert(v);
    }
    let mut out = Vec::new();
    for i in 0.. {
        let Some(cmd) = by_key.get(&format!("{i}cmdline")) else { break };
        let params = by_key.get(&format!("{i}parameters")).copied().unwrap_or_default();
        out.push(ScriptEntry { cmd_line: (*cmd).to_owned(), parameters: params.to_owned() });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_scripts_ini() {
        let text = "\r\n[Startup]\r\n0CmdLine=setup.sh\r\n0Parameters=--fast\r\n1CmdLine=win.bat\r\n1Parameters=\r\n[Shutdown]\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let ini = Ini::from_bytes(&bytes);
        let s = scripts_in(&ini, "startup");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], ScriptEntry { cmd_line: "setup.sh".into(), parameters: "--fast".into() });
        assert!(scripts_in(&ini, "Shutdown").is_empty());
        assert!(scripts_in(&ini, "Logon").is_empty());
    }

    /// #89: each script was looked up by walking the whole section, so a
    /// scripts.ini of some megabytes held the refresh for hours.
    #[test]
    fn fuzz_regression_many_scripts_are_listed_fast() {
        const N: usize = 200_000;
        let mut text = String::from("[Startup]\n");
        for i in 0..N {
            text.push_str(&format!("{i}CmdLine=s{i}.sh\n{i}Parameters=-{i}\n"));
        }
        // As before: any case, the first of a repeated key, and the list ends at the first gap.
        text.push_str("0CMDLINE=other.sh\n");
        text.push_str(&format!("{}cmdline=after-the-gap.sh\n", N + 1));
        let ini = Ini::parse(&text);
        let start = std::time::Instant::now();
        let s = scripts_in(&ini, "startup");
        assert!(start.elapsed() < std::time::Duration::from_secs(20), "{:?}", start.elapsed());
        assert_eq!(s.len(), N);
        assert_eq!(s[0], ScriptEntry { cmd_line: "s0.sh".into(), parameters: "-0".into() });
        assert_eq!(s[N - 1], ScriptEntry { cmd_line: format!("s{}.sh", N - 1), parameters: format!("-{}", N - 1) });
    }

    #[test]
    fn gpt_ini() {
        let ini = Ini::from_bytes(b"[General]\r\nVersion=65539\r\ndisplayName=New Group Policy Object\r\n");
        assert_eq!(ini.get("general", "VERSION"), Some("65539"));
    }
}
