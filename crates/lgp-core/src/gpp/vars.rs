//! Variables in preference items (`%LogonUser%`, `%ComputerName%`, ...) and
//! Windows paths on Linux.
//!
//! GPMC lets an admin write variables in most text fields; the Windows client
//! replaces them when it applies the item. [`Vars`] holds the values lgp knows
//! (the caller fills it in) and [`Vars::expand`] replaces them, refusing a
//! variable it does not know rather than guessing. Names are case-insensitive,
//! as on Windows.
//!
//! [`linux_path`] maps a path from an item to a Linux path: an absolute Linux
//! path is used as it is, and a Windows path without a drive letter has its
//! backslashes turned into slashes. `%SystemDrive%` is empty on Linux, so
//! `%SystemDrive%\opt\tools\run.sh` becomes `/opt/tools/run.sh`, and with
//! `%HomeDrive%` empty and `%HomePath%` the home directory,
//! `%HomeDrive%%HomePath%\bin\x.sh` becomes `/home/jdoe/bin/x.sh`. Drive letters
//! (`C:\...`), UNC paths and relative paths have no Linux counterpart.

use std::collections::BTreeMap;

/// Variable values by name (case-insensitive).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars {
    map: BTreeMap<String, String>,
}

impl Vars {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.map.insert(name.to_ascii_uppercase(), value.into());
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.map.get(&name.to_ascii_uppercase()).map(String::as_str)
    }

    /// Replaces every `%Name%`. `Err(name)`: the first variable lgp does not
    /// know. A `%` that does not start a variable name is kept.
    pub fn expand(&self, text: &str) -> Result<String, String> {
        let mut unknown = None;
        let out = self.replace(text, &mut |name| {
            unknown.get_or_insert_with(|| name.to_owned());
            None
        });
        match unknown {
            Some(name) => Err(name),
            None => Ok(out),
        }
    }

    /// Like [`Vars::expand`], but variables lgp does not know stay as written.
    pub fn expand_known(&self, text: &str) -> String {
        self.replace(text, &mut |_| None)
    }

    fn replace(&self, text: &str, unknown: &mut dyn FnMut(&str) -> Option<String>) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let name_len = after.find('%').filter(|&n| n > 0 && after[..n].chars().all(|c| c.is_ascii_alphanumeric() || "_()".contains(c)));
            match name_len {
                Some(n) => {
                    let name = &after[..n];
                    match self.get(name).map(str::to_owned).or_else(|| unknown(name)) {
                        Some(v) => out.push_str(&v),
                        None => {
                            out.push('%');
                            out.push_str(name);
                            out.push('%');
                        }
                    }
                    rest = &after[n + 1..];
                }
                None => {
                    out.push('%');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// The Linux path for a path from a preference item, variables already
/// expanded (see the module docs). `None`: no Linux counterpart.
pub fn linux_path(path: &str) -> Option<String> {
    let p = path.trim();
    if p.is_empty() || p.chars().any(char::is_control) || p.starts_with("\\\\") || p.starts_with("//") {
        return None;
    }
    if !p.starts_with('/') && !p.starts_with('\\') {
        return None;
    }
    Some(p.replace('\\', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> Vars {
        let mut v = Vars::new();
        v.set("LogonUser", "jdoe");
        v.set("SystemDrive", "");
        v.set("HomeDrive", "");
        v.set("HomePath", "/home/jdoe");
        v.set("ProgramFiles(x86)", "/opt");
        v
    }

    #[test]
    fn expands_known_variables_case_insensitively() {
        let v = vars();
        assert_eq!(v.expand(r"\\fs01\home\%LOGONUSER%").unwrap(), r"\\fs01\home\jdoe");
        assert_eq!(v.expand("%logonuser%-%ProgramFiles(x86)%").unwrap(), "jdoe-/opt");
        assert_eq!(v.expand("50% off, 100%").unwrap(), "50% off, 100%", "a % that starts no name is kept");
        assert_eq!(v.expand("%%LogonUser%").unwrap(), "%jdoe");
        assert_eq!(v.expand("a %Unknown% b %Other%"), Err("Unknown".to_string()));
        assert_eq!(v.expand_known("%Unknown% %LogonUser%"), "%Unknown% jdoe");
        assert_eq!(v.get("homepath"), Some("/home/jdoe"));
    }

    #[test]
    fn windows_paths_on_linux() {
        let v = vars();
        let lp = |s: &str| linux_path(&v.expand(s).unwrap());
        assert_eq!(lp("/usr/local/bin/backup.sh").as_deref(), Some("/usr/local/bin/backup.sh"));
        assert_eq!(lp(r"%SystemDrive%\opt\tools\run.sh").as_deref(), Some("/opt/tools/run.sh"));
        assert_eq!(lp(r"%HomeDrive%%HomePath%\bin\x.sh").as_deref(), Some("/home/jdoe/bin/x.sh"));
        for none in [r"C:\Windows\System32\cmd.exe", r"\\server\share\x.sh", "relative/x.sh", "", "/a\nb"] {
            assert_eq!(linux_path(none), None, "{none:?}");
        }
    }
}
