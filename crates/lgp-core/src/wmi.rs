//! WMI filters for Linux.
//!
//! Windows evaluates a GPO's WMI filter (WQL queries) against WMI. Linux has no
//! WMI, so lgp defines its own namespace, `root\LinuxGP`, with one class,
//! `LinuxGP_OperatingSystem`, whose properties come from `/etc/os-release` and
//! the kernel. Admins create filters in GPMC exactly as for Windows, e.g.
//!
//! ```text
//! Namespace: root\LinuxGP
//! Query:     SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'ubuntu' AND VersionID >= '24.04'
//! ```
//!
//! A filter whose queries target any other namespace was written for Windows
//! and does not match a Linux machine, so the GPO is denied.

use std::collections::BTreeMap;

pub const LINUX_NAMESPACE: &str = r"root\LinuxGP";
pub const LINUX_CLASS: &str = "LinuxGP_OperatingSystem";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiQuery {
    pub namespace: String,
    pub query: String,
}

/// Parses the `msWMI-Parm2` attribute of an msWMI-Som object:
/// `1;3;10;<qlen>;WQL;<nslen>;<namespace>;<query>;` (one group per query).
pub fn parse_parm2(s: &str) -> Vec<WmiQuery> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut from = 0usize; // char index
    while let Some(rel) = find_chars(&chars[from..], ";WQL;") {
        let at = from + rel;
        let before: String = chars[..at].iter().collect();
        let qlen: usize = match before.rsplit(';').next().and_then(|n| n.trim().parse().ok()) {
            Some(n) => n,
            None => break,
        };
        let mut p = at + 5;
        let nslen_end = match chars[p..].iter().position(|&c| c == ';') {
            Some(i) => p + i,
            None => break,
        };
        let nslen: usize = match chars[p..nslen_end].iter().collect::<String>().trim().parse() {
            Ok(n) => n,
            Err(_) => break,
        };
        p = nslen_end + 1;
        if p + nslen + 1 + qlen > chars.len() {
            break;
        }
        let namespace: String = chars[p..p + nslen].iter().collect();
        p += nslen + 1; // skip ';'
        let query: String = chars[p..p + qlen].iter().collect();
        out.push(WmiQuery { namespace, query });
        from = p + qlen;
    }
    out
}

fn find_chars(hay: &[char], needle: &str) -> Option<usize> {
    let n: Vec<char> = needle.chars().collect();
    hay.windows(n.len()).position(|w| w == n.as_slice())
}

/// Evaluates a filter: every query must match (Windows semantics).
pub fn evaluate(queries: &[WmiQuery], facts: &BTreeMap<String, String>) -> Result<bool, String> {
    if queries.is_empty() {
        return Ok(true);
    }
    for q in queries {
        if !q.namespace.eq_ignore_ascii_case(LINUX_NAMESPACE) {
            return Err(format!("namespace {} is not {LINUX_NAMESPACE} (filter is for Windows)", q.namespace));
        }
        if !evaluate_query(&q.query, facts)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Evaluates one `SELECT ... FROM LinuxGP_OperatingSystem [WHERE ...]` query.
pub fn evaluate_query(query: &str, facts: &BTreeMap<String, String>) -> Result<bool, String> {
    let tokens = tokenize(query)?;
    let mut p = Parser { t: tokens, i: 0, facts };
    p.keyword("SELECT")?;
    // Column list: anything up to FROM.
    while !p.at_keyword("FROM") {
        if p.next().is_none() {
            return Err("missing FROM".into());
        }
    }
    p.keyword("FROM")?;
    match p.next() {
        Some(Tok::Ident(class)) if class.eq_ignore_ascii_case(LINUX_CLASS) => {}
        Some(Tok::Ident(class)) => return Err(format!("unknown class {class} (use {LINUX_CLASS})")),
        _ => return Err("expected a class name after FROM".into()),
    }
    if p.peek().is_none() {
        return Ok(true);
    }
    p.keyword("WHERE")?;
    let v = p.or()?;
    if p.peek().is_some() {
        return Err("unexpected text after WHERE clause".into());
    }
    Ok(v)
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num(String),
    Op(String),
    LParen,
    RParen,
    Comma,
    Star,
}

fn tokenize(s: &str) -> Result<Vec<Tok>, String> {
    let c: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '\'' || ch == '"' {
            let q = ch;
            let mut v = String::new();
            i += 1;
            while i < c.len() && c[i] != q {
                v.push(c[i]);
                i += 1;
            }
            if i == c.len() {
                return Err("unterminated string".into());
            }
            i += 1;
            out.push(Tok::Str(v));
        } else if ch.is_ascii_digit() {
            let st = i;
            while i < c.len() && (c[i].is_ascii_digit() || c[i] == '.') {
                i += 1;
            }
            out.push(Tok::Num(c[st..i].iter().collect()));
        } else if ch.is_alphabetic() || ch == '_' {
            let st = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(c[st..i].iter().collect()));
        } else {
            let two: String = c[i..(i + 2).min(c.len())].iter().collect();
            if ["<=", ">=", "<>", "!="].contains(&two.as_str()) {
                out.push(Tok::Op(two));
                i += 2;
                continue;
            }
            out.push(match ch {
                '(' => Tok::LParen,
                ')' => Tok::RParen,
                ',' => Tok::Comma,
                '*' => Tok::Star,
                '=' | '<' | '>' => Tok::Op(ch.to_string()),
                _ => return Err(format!("unexpected character {ch:?}")),
            });
            i += 1;
        }
    }
    Ok(out)
}

struct Parser<'a> {
    t: Vec<Tok>,
    i: usize,
    facts: &'a BTreeMap<String, String>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).cloned();
        self.i += 1;
        t
    }
    fn at_keyword(&self, k: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(w)) if w.eq_ignore_ascii_case(k))
    }
    fn keyword(&mut self, k: &str) -> Result<(), String> {
        if self.at_keyword(k) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected {k}"))
        }
    }

    fn or(&mut self) -> Result<bool, String> {
        let mut v = self.and()?;
        while self.at_keyword("OR") {
            self.i += 1;
            let r = self.and()?;
            v = v || r;
        }
        Ok(v)
    }

    fn and(&mut self) -> Result<bool, String> {
        let mut v = self.not()?;
        while self.at_keyword("AND") {
            self.i += 1;
            let r = self.not()?;
            v = v && r;
        }
        Ok(v)
    }

    fn not(&mut self) -> Result<bool, String> {
        if self.at_keyword("NOT") {
            self.i += 1;
            return Ok(!self.not()?);
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<bool, String> {
        if self.peek() == Some(&Tok::LParen) {
            self.i += 1;
            let v = self.or()?;
            if self.next() != Some(Tok::RParen) {
                return Err("expected )".into());
            }
            return Ok(v);
        }
        let prop = match self.next() {
            Some(Tok::Ident(p)) => p,
            _ => return Err("expected a property name".into()),
        };
        let actual = self
            .facts
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&prop))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("unknown property {prop}"))?;
        if self.at_keyword("IS") {
            self.i += 1;
            let negate = self.at_keyword("NOT");
            if negate {
                self.i += 1;
            }
            self.keyword("NULL")?;
            return Ok(actual.is_empty() == !negate);
        }
        let op = match self.next() {
            Some(Tok::Op(o)) => o,
            Some(Tok::Ident(w)) if w.eq_ignore_ascii_case("LIKE") => "LIKE".into(),
            _ => return Err(format!("expected an operator after {prop}")),
        };
        let expected = match self.next() {
            Some(Tok::Str(s)) | Some(Tok::Num(s)) => s,
            Some(Tok::Ident(w)) if w.eq_ignore_ascii_case("TRUE") || w.eq_ignore_ascii_case("FALSE") => w.to_ascii_lowercase(),
            _ => return Err(format!("expected a value after {prop} {op}")),
        };
        Ok(match op.as_str() {
            "LIKE" => like(&actual, &expected),
            "=" => compare(&actual, &expected) == std::cmp::Ordering::Equal,
            "!=" | "<>" => compare(&actual, &expected) != std::cmp::Ordering::Equal,
            "<" => compare(&actual, &expected) == std::cmp::Ordering::Less,
            "<=" => compare(&actual, &expected) != std::cmp::Ordering::Greater,
            ">" => compare(&actual, &expected) == std::cmp::Ordering::Greater,
            ">=" => compare(&actual, &expected) != std::cmp::Ordering::Less,
            other => return Err(format!("unsupported operator {other}")),
        })
    }
}

/// Version-aware comparison: "24.04" < "24.10" < "25", case-insensitive text otherwise.
fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| s.split('.').map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>();
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => {
            let n = x.len().max(y.len());
            let get = |v: &Vec<u64>, i: usize| v.get(i).copied().unwrap_or(0);
            (0..n).map(|i| get(&x, i).cmp(&get(&y, i))).find(|o| o.is_ne()).unwrap_or(std::cmp::Ordering::Equal)
        }
        _ => a.to_lowercase().cmp(&b.to_lowercase()),
    }
}

/// WQL LIKE with `%` and `_`, case-insensitive.
fn like(value: &str, pattern: &str) -> bool {
    fn go(v: &[char], p: &[char]) -> bool {
        match p.first() {
            None => v.is_empty(),
            Some('%') => (0..=v.len()).any(|i| go(&v[i..], &p[1..])),
            Some('_') => !v.is_empty() && go(&v[1..], &p[1..]),
            Some(c) => v.first().is_some_and(|x| x == c) && go(&v[1..], &p[1..]),
        }
    }
    let v: Vec<char> = value.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    go(&v, &p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        [
            ("ID", "ubuntu"),
            ("IDLike", "debian"),
            ("VersionID", "24.04"),
            ("Hostname", "web01"),
            ("Architecture", "x86_64"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn parses_parm2() {
        let q = "SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'ubuntu'";
        let ns = r"root\LinuxGP";
        let s = format!("1;3;10;{};WQL;{};{};{};", q.chars().count(), ns.len(), ns, q);
        let parsed = parse_parm2(&s);
        assert_eq!(parsed, vec![WmiQuery { namespace: ns.into(), query: q.into() }]);

        let q2 = "SELECT * FROM Win32_OperatingSystem WHERE Version like \"10.%\"";
        let ns2 = r"root\CIMv2";
        let two = format!("2;3;10;{};WQL;{};{};{};3;10;{};WQL;{};{};{};", q.len(), ns.len(), ns, q, q2.len(), ns2.len(), ns2, q2);
        assert_eq!(parse_parm2(&two).len(), 2);
    }

    #[test]
    fn evaluates_queries() {
        let f = facts();
        let t = |w: &str| evaluate_query(&format!("SELECT * FROM LinuxGP_OperatingSystem WHERE {w}"), &f);
        assert_eq!(t("ID = 'ubuntu'"), Ok(true));
        assert_eq!(t("id = \"UBUNTU\""), Ok(true));
        assert_eq!(t("ID = 'ubuntu' AND VersionID >= '22.04'"), Ok(true));
        assert_eq!(t("VersionID >= 24.10"), Ok(false));
        assert_eq!(t("ID = 'rhel' OR (IDLike LIKE '%deb%' AND NOT Hostname LIKE 'db%')"), Ok(true));
        assert_eq!(t("Hostname LIKE 'web__'"), Ok(true));
        assert_eq!(t("ID <> 'ubuntu'"), Ok(false));
        assert!(t("Nope = 1").is_err());
        assert_eq!(evaluate_query("SELECT * FROM LinuxGP_OperatingSystem", &f), Ok(true));
        assert!(evaluate_query("SELECT * FROM Win32_OperatingSystem", &f).is_err());
    }

    #[test]
    fn windows_filters_do_not_match_linux() {
        let q = vec![WmiQuery { namespace: r"root\CIMv2".into(), query: "SELECT * FROM Win32_OperatingSystem".into() }];
        assert!(evaluate(&q, &facts()).is_err());
        assert_eq!(evaluate(&[], &facts()), Ok(true));
    }
}
