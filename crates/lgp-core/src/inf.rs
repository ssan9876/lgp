//! Security templates: the `GptTmpl.inf` GPMC writes for Computer Configuration >
//! Windows Settings > Security Settings, at
//! `<GPO>/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`.
//!
//! The file is an INF (UTF-16LE with a byte order mark as GPMC writes it, or
//! 8-bit) made of `[Section]` headers and lines. Every section is kept as data,
//! in file order, with each line both as written ([`Line::raw`]) and split into
//! `key = value`, so one parser serves every part of Security Settings:
//!
//! * `[System Access]`: password and lockout policy (`MinimumPasswordLength = 14`).
//! * `[Group Membership]`: Restricted Groups (`*S-1-5-32-544__Members = *S-1-5-21-...-512,jdoe`).
//! * `[Privilege Rights]`, `[Registry Values]`, `[Event Audit]`, `[Kerberos Policy]`, ...
//! * `[Unicode]` and `[Version]` (`signature="$CHICAGO$"`).
//!
//! Several GPOs are combined per setting with [`merge`]: for each key of a section,
//! the highest-precedence GPO that sets it wins, as on Windows.
//!
//! Like SetupAPI, which secedit uses: `;` starts a comment outside double quotes,
//! sections with the same name are one section, and within a section the first line
//! with a key is the one that counts ([`Section::get`]). Line continuations (a
//! trailing `\`) are not joined: GPMC never writes them, and values such as
//! registry paths may end with a backslash.

use crate::inifile::decode_text;

/// One line of a section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The line as written, without its comment and surrounding blanks.
    pub raw: String,
    /// The text before the first `=` outside quotes, trimmed and unquoted;
    /// `None` for a line without `=` (`[File Security]` and `[Service General
    /// Setting]` lines are comma-separated fields only).
    pub key: Option<String>,
    /// The text after that `=`, trimmed, quotes kept (the whole line when there
    /// is no key).
    pub value: String,
}

impl Line {
    /// Whether the line's key is `key` (case-insensitive, as Windows compares them).
    pub fn key_is(&self, key: &str) -> bool {
        self.key.as_deref().is_some_and(|k| k.eq_ignore_ascii_case(key))
    }

    /// The comma-separated fields of the value, trimmed and unquoted
    /// (`*S-1-5-32-544,"a, b"` gives `*S-1-5-32-544` and `a, b`). An empty value
    /// has no fields.
    pub fn fields(&self) -> Vec<String> {
        if self.value.is_empty() {
            return Vec::new();
        }
        split_outside_quotes(&self.value, ',').into_iter().map(|f| unquote(f.trim())).collect()
    }

    /// The value unquoted (`"$CHICAGO$"` gives `$CHICAGO$`).
    pub fn text(&self) -> String {
        unquote(&self.value)
    }

    /// The value as a whole number (`14`, `-1`); `None` when it is not one.
    pub fn number(&self) -> Option<i64> {
        self.text().trim().parse().ok()
    }
}

/// A `[Section]` and its lines, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The name as written, without the brackets.
    pub name: String,
    pub lines: Vec<Line>,
}

impl Section {
    /// The first line with this key.
    pub fn get(&self, key: &str) -> Option<&Line> {
        self.lines.iter().find(|l| l.key_is(key))
    }

    /// The lines that have a key, the first one of each key only, in file order.
    pub fn settings(&self) -> impl Iterator<Item = &Line> {
        self.lines.iter().enumerate().filter(|(i, l)| l.key.as_deref().is_some_and(|k| !self.lines[..*i].iter().any(|p| p.key_is(k)))).map(|(_, l)| l)
    }
}

/// A parsed security template.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inf {
    /// Sections in file order; repeated sections are merged into the first.
    pub sections: Vec<Section>,
}

impl Inf {
    pub fn parse(text: &str) -> Inf {
        let mut inf = Inf::default();
        let mut current: Option<usize> = None;
        for raw in text.trim_start_matches('\u{feff}').lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.split_once(']')).map(|(n, _)| n.trim()) {
                current = Some(match inf.sections.iter().position(|s| s.name.eq_ignore_ascii_case(name)) {
                    Some(i) => i,
                    None => {
                        inf.sections.push(Section { name: name.to_owned(), lines: Vec::new() });
                        inf.sections.len() - 1
                    }
                });
                continue;
            }
            // Lines before the first section belong to none (SetupAPI ignores them too).
            let Some(i) = current else { continue };
            let parsed = match find_outside_quotes(line, '=') {
                Some(eq) => Line { raw: line.to_owned(), key: Some(unquote(line[..eq].trim())), value: line[eq + 1..].trim().to_owned() },
                None => Line { raw: line.to_owned(), key: None, value: line.to_owned() },
            };
            inf.sections[i].lines.push(parsed);
        }
        inf
    }

    /// Decodes UTF-16LE (with or without a byte order mark), UTF-8 or 8-bit text.
    pub fn from_bytes(bytes: &[u8]) -> Inf {
        Self::parse(&decode_text(bytes))
    }

    /// The section with this name (case-insensitive).
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// The first line with `key` in `section`.
    pub fn get(&self, section: &str, key: &str) -> Option<&Line> {
        self.section(section)?.get(key)
    }
}

/// A setting after [`merge`]: the line that won, and the document it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged<'a, S> {
    pub source: &'a S,
    pub line: &'a Line,
}

/// Combines one section of several templates the way Windows combines GPOs: per
/// key, the line of the last document that sets it wins. `docs` are in order of
/// application, lowest precedence first (the engine's GPO order), each with what
/// identifies it (a GPO name, for example). Keys are compared case-insensitively;
/// the result is in order of each key's first appearance. Lines without a key
/// are left out.
pub fn merge<'a, S>(docs: &'a [(S, Inf)], section: &str) -> Vec<Merged<'a, S>> {
    let mut out: Vec<Merged<'a, S>> = Vec::new();
    for (source, inf) in docs {
        let Some(sec) = inf.section(section) else { continue };
        for line in sec.settings() {
            let key = line.key.as_deref().unwrap_or_default();
            match out.iter_mut().find(|m| m.line.key_is(key)) {
                Some(m) => *m = Merged { source, line },
                None => out.push(Merged { source, line }),
            }
        }
    }
    out
}

/// Removes a `;` comment that is outside double quotes.
fn strip_comment(line: &str) -> &str {
    match find_outside_quotes(line, ';') {
        Some(i) => &line[..i],
        None => line,
    }
}

fn find_outside_quotes(s: &str, wanted: char) -> Option<usize> {
    let mut quoted = false;
    for (i, c) in s.char_indices() {
        if c == '"' {
            quoted = !quoted;
        } else if c == wanted && !quoted {
            return Some(i);
        }
    }
    None
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = find_outside_quotes(rest, sep) {
        out.push(&rest[..i]);
        rest = &rest[i + sep.len_utf8()..];
    }
    out.push(rest);
    out
}

/// `"text"` gives `text`, with `""` inside read as one `"`; anything else is returned as is.
fn unquote(s: &str) -> String {
    match s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) if s.len() >= 2 => inner.replace("\"\"", "\""),
        _ => s.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        b.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        b
    }

    #[test]
    fn utf16_with_bom_and_8bit_parse_the_same() {
        let text = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\nLockoutBadCount = 3\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n";
        let a = Inf::from_bytes(&utf16(text));
        let b = Inf::from_bytes(text.as_bytes());
        assert_eq!(a, b);
        assert_eq!(a.sections.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Unicode", "System Access", "Version"]);
        assert_eq!(a.get("system access", "minimumpasswordlength").unwrap().number(), Some(14));
        assert_eq!(a.get("Version", "signature").unwrap().text(), "$CHICAGO$");
        assert_eq!(a.get("Version", "signature").unwrap().value, "\"$CHICAGO$\"");
        // Latin-1 text that is not UTF-8.
        let latin1 = Inf::from_bytes(b"[Group Membership]\r\n*S-1-5-32-544__Members = Jos\xe9\r\n");
        assert_eq!(latin1.get("Group Membership", "*S-1-5-32-544__Members").unwrap().text(), "Jos\u{e9}");
    }

    #[test]
    fn comments_quotes_and_lines_without_a_key() {
        let inf = Inf::parse(
            "; header comment\nstray = before any section\n[Privilege Rights] ; trailing\n\
             SeInteractiveLogonRight = *S-1-5-32-544, \"CORP\\Linux Admins\" ; who may log on\n\
             SeDenyNetworkLogonRight =\n\
             [File Security]\n\"%SystemRoot%\\x;y\",0,\"D:PAR(A;;FA;;;BA)\"\n\
             [Registry Values]\nMACHINE\\Software\\Path=1,\"a=b; c\"\n",
        );
        let pr = inf.section("privilege rights").unwrap();
        let logon = pr.get("SeInteractiveLogonRight").unwrap();
        assert_eq!(logon.raw, "SeInteractiveLogonRight = *S-1-5-32-544, \"CORP\\Linux Admins\"");
        assert_eq!(logon.fields(), ["*S-1-5-32-544", "CORP\\Linux Admins"]);
        assert!(pr.get("SeDenyNetworkLogonRight").unwrap().fields().is_empty());
        let fs = &inf.section("File Security").unwrap().lines[0];
        assert_eq!(fs.key, None);
        assert_eq!(fs.fields(), ["%SystemRoot%\\x;y", "0", "D:PAR(A;;FA;;;BA)"]);
        let rv = inf.get("Registry Values", "MACHINE\\Software\\Path").unwrap();
        assert_eq!(rv.fields(), ["1", "a=b; c"]);
        assert_eq!(inf.sections.len(), 3, "nothing before the first section");
        assert_eq!(unquote("\"say \"\"hi\"\"\""), "say \"hi\"");
        assert_eq!(unquote("\""), "\"");
    }

    #[test]
    fn duplicate_keys_and_sections() {
        let inf = Inf::parse("[System Access]\nLockoutBadCount = 3\n[Version]\nRevision=1\n[system access]\nlockoutbadcount = 5\nLockoutDuration = 30\n");
        let sa = inf.section("System Access").unwrap();
        assert_eq!(sa.lines.len(), 3, "the repeated section is merged into the first");
        assert_eq!(sa.get("LockoutBadCount").unwrap().number(), Some(3), "the first line with a key counts");
        let keys: Vec<_> = sa.settings().map(|l| l.key.clone().unwrap()).collect();
        assert_eq!(keys, ["LockoutBadCount", "LockoutDuration"]);
        assert_eq!(Inf::parse("[S]\nk = not a number\n").get("S", "k").unwrap().number(), None);
    }

    #[test]
    fn merge_lets_the_highest_precedence_gpo_win_per_key() {
        let domain = Inf::parse("[System Access]\nMinimumPasswordLength = 7\nLockoutBadCount = 0\nPasswordComplexity = 1\n");
        let ou = Inf::parse("[System Access]\nlockoutbadcount = 3\nMinimumPasswordLength = 14\n[Group Membership]\n*S-1-5-32-544__Members = jdoe\n");
        let none = Inf::parse("[Version]\nRevision=1\n");
        let docs = vec![("Default Domain Policy", domain), ("Nothing", none), ("Linux Servers", ou)];
        let m = merge(&docs, "system access");
        let got: Vec<(&str, &str, &str)> = m.iter().map(|m| (*m.source, m.line.key.as_deref().unwrap(), m.line.value.as_str())).collect();
        assert_eq!(
            got,
            [("Linux Servers", "MinimumPasswordLength", "14"), ("Linux Servers", "lockoutbadcount", "3"), ("Default Domain Policy", "PasswordComplexity", "1")]
        );
        assert_eq!(merge(&docs, "Group Membership").len(), 1);
        assert!(merge(&docs, "Event Audit").is_empty());
    }
}
