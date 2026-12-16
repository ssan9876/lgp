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

/// Parses an msWMI-Som's `msWMI-Parm2` as GPMC writes it (checked against GPMC's own parser):
/// `<count>;` then per query `<len(lang)>;<len(namespace)>;<len(query)>;<lang>;<namespace>;<query>;`,
/// lengths in UTF-16 code units. Empty means no queries; anything else that does not parse
/// completely is an error, so the caller can deny the GPO instead of guessing.
pub fn parse_parm2(s: &str) -> Result<Vec<WmiQuery>, String> {
    if s.trim_matches(blank).is_empty() {
        return Ok(Vec::new());
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut r = Reader { u: &units, p: 0 };
    let count = r.number("query count")?;
    let mut out = Vec::new();
    for n in 1..=count {
        let at = |e: String| format!("query {n} of {count}: {e}");
        let lang_len = r.number("language length").map_err(at)?;
        let ns_len = r.number("namespace length").map_err(at)?;
        let query_len = r.number("query length").map_err(at)?;
        let lang = r.field(lang_len, "language").map_err(at)?;
        let namespace = r.field(ns_len, "namespace").map_err(at)?;
        let query = r.field(query_len, "query").map_err(at)?;
        if !lang.eq_ignore_ascii_case("WQL") {
            return Err(at(format!("query language {lang:?} is not WQL")));
        }
        out.push(WmiQuery { namespace, query });
    }
    if !r.at_end() {
        return Err(format!("unexpected text after {count} queries"));
    }
    Ok(out)
}

fn blank(c: char) -> bool {
    c.is_whitespace() || c == '\0'
}

struct Reader<'a> {
    u: &'a [u16],
    p: usize,
}

impl Reader<'_> {
    fn at_end(&self) -> bool {
        char::decode_utf16(self.u[self.p.min(self.u.len())..].iter().copied()).all(|c| c.is_ok_and(blank))
    }

    fn number(&mut self, what: &str) -> Result<usize, String> {
        let rest = &self.u[self.p.min(self.u.len())..];
        let Some(end) = rest.iter().position(|&c| c == u16::from(b';')) else {
            return Err(format!("missing {what}"));
        };
        let text = String::from_utf16_lossy(&rest[..end]);
        let n = text.trim().parse().map_err(|_| format!("{what} {text:?} is not a number"))?;
        self.p += end + 1;
        Ok(n)
    }

    /// `<len code units>;`, the final `;` optional at the end of the value.
    fn field(&mut self, len: usize, what: &str) -> Result<String, String> {
        let end = self.p.checked_add(len).filter(|&e| e <= self.u.len()).ok_or_else(|| format!("{what} is shorter than its length {len}"))?;
        let text = String::from_utf16(&self.u[self.p..end]).map_err(|_| format!("{what} is not valid UTF-16 at its length {len}"))?;
        match self.u.get(end) {
            Some(&c) if c == u16::from(b';') => self.p = end + 1,
            None => self.p = end,
            Some(_) => return Err(format!("{what} does not end at its length {len}")),
        }
        Ok(text)
    }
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
/// A WHERE clause nested more than 64 levels deep (`(` and `NOT`) is an error.
pub fn evaluate_query(query: &str, facts: &BTreeMap<String, String>) -> Result<bool, String> {
    let tokens = tokenize(query)?;
    let mut p = Parser { t: tokens, i: 0, depth: 0, facts };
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

/// Deeper nesting of `(` and `NOT` than this is refused, so a hostile filter
/// cannot exhaust the stack (real filters nest a few levels).
const MAX_NESTING: usize = 64;

struct Parser<'a> {
    t: Vec<Tok>,
    i: usize,
    /// Current nesting of `(` and `NOT`.
    depth: usize,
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

    /// Runs `f` one nesting level deeper, refusing to go past [`MAX_NESTING`].
    fn nested(&mut self, f: impl FnOnce(&mut Self) -> Result<bool, String>) -> Result<bool, String> {
        if self.depth >= MAX_NESTING {
            return Err(format!("WHERE clause nested deeper than {MAX_NESTING} levels"));
        }
        self.depth += 1;
        let v = f(self);
        self.depth -= 1;
        v
    }

    fn not(&mut self) -> Result<bool, String> {
        if self.at_keyword("NOT") {
            self.i += 1;
            return self.nested(|p| Ok(!p.not()?));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<bool, String> {
        if self.peek() == Some(&Tok::LParen) {
            self.i += 1;
            let v = self.nested(Self::or)?;
            if self.next() != Some(Tok::RParen) {
                return Err("expected )".into());
            }
            return Ok(v);
        }
        let prop = match self.next() {
            Some(Tok::Ident(p)) => p,
            _ => return Err("expected a property name".into()),
        };
        let actual =
            self.facts.iter().find(|(k, _)| k.eq_ignore_ascii_case(&prop)).map(|(_, v)| v.clone()).ok_or_else(|| format!("unknown property {prop}"))?;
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

/// WQL LIKE with `%` and `_`, case-insensitive. Iterative, in time proportional
/// to value length times pattern length: the pattern comes from AD, so a run of
/// `%` must not cost exponential time or a deep recursion.
fn like(value: &str, pattern: &str) -> bool {
    let v: Vec<char> = value.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut i, mut j) = (0, 0);
    // After the last `%` seen: the pattern position following it, and the value
    // position it has matched up to. On a mismatch the `%` takes one more character.
    let mut star: Option<(usize, usize)> = None;
    while i < v.len() {
        if j < p.len() && p[j] == '%' {
            star = Some((j + 1, i));
            j += 1;
        } else if j < p.len() && (p[j] == '_' || p[j] == v[i]) {
            i += 1;
            j += 1;
        } else if let Some((after, upto)) = star {
            star = Some((after, upto + 1));
            i = upto + 1;
            j = after;
        } else {
            return false;
        }
    }
    p[j..].iter().all(|&c| c == '%')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> BTreeMap<String, String> {
        [("ID", "ubuntu"), ("IDLike", "debian"), ("VersionID", "24.04"), ("Hostname", "web01"), ("Architecture", "x86_64")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const DEBIAN: &str = "SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'debian'";
    const WORKSTATION: &str = "SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1";

    fn q(namespace: &str, query: &str) -> WmiQuery {
        WmiQuery { namespace: namespace.into(), query: query.into() }
    }

    // The msWMI-Parm2 strings below are exactly as GPMC stores them, and
    // GPMC's own parser (GPMgmt.GPM GetQueryList) reads them the same way.
    #[test]
    fn parses_gpmc_parm2() {
        let one = r"1;3;12;57;WQL;root\LinuxGP;SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'debian';";
        assert_eq!(parse_parm2(one), Ok(vec![q(r"root\LinuxGP", DEBIAN)]));

        let cimv2 = r"1;3;10;57;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1;";
        assert_eq!(parse_parm2(cimv2), Ok(vec![q(r"root\CIMv2", WORKSTATION)]));

        let two = format!(r"2;3;12;57;WQL;root\LinuxGP;{DEBIAN};3;10;57;WQL;root\CIMv2;{WORKSTATION};");
        assert_eq!(parse_parm2(&two), Ok(vec![q(r"root\LinuxGP", DEBIAN), q(r"root\CIMv2", WORKSTATION)]));

        // Tolerated: no trailing ';', trailing NUL or newline, lower-case language.
        assert_eq!(parse_parm2(&one[..one.len() - 1]), Ok(vec![q(r"root\LinuxGP", DEBIAN)]));
        assert_eq!(parse_parm2(&format!("{one}\0")), Ok(vec![q(r"root\LinuxGP", DEBIAN)]));
        assert_eq!(parse_parm2(&format!("{cimv2}\r\n")), Ok(vec![q(r"root\CIMv2", WORKSTATION)]));
        assert_eq!(parse_parm2(&cimv2.replace("WQL", "wql")), Ok(vec![q(r"root\CIMv2", WORKSTATION)]));
        assert_eq!(parse_parm2(""), Ok(vec![]));
        assert_eq!(parse_parm2("0;"), Ok(vec![]));
    }

    #[test]
    fn lengths_count_utf16_code_units() {
        // U+1F427 is one char but two UTF-16 code units, as Windows counts it.
        let query = "SELECT * FROM LinuxGP_OperatingSystem WHERE Hostname = '\u{1F427}'";
        let units = query.encode_utf16().count();
        assert_eq!(units, query.chars().count() + 1);
        let s = format!(r"1;3;12;{units};WQL;root\LinuxGP;{query};");
        assert_eq!(parse_parm2(&s), Ok(vec![q(r"root\LinuxGP", query)]));
    }

    #[test]
    fn rejects_parm2_that_does_not_parse() {
        let err = |s: &str| parse_parm2(s).expect_err(s);
        // lgp's old, invented format: GPMC misparses it too.
        err(&format!(r"1;3;10;57;WQL;12;root\LinuxGP;{DEBIAN};"));
        assert!(err(&format!(r"2;3;12;57;WQL;root\LinuxGP;{DEBIAN};")).contains("query 2 of 2"));
        err(&format!(r"1;3;12;57;WQL;root\LinuxGP;{}", &DEBIAN[..40]));
        err(r"1;3;12;57;WQL;root\LinuxGP");
        err("1;3;12;");
        err(&format!(r"1;3;12;56;WQL;root\LinuxGP;{DEBIAN};"));
        err(&format!(r"1;3;11;57;WQL;root\LinuxGP;{DEBIAN};"));
        err("not a filter");
        err("x;3;12;57;");
        err(&format!(r"1;3;12;57;WQL;root\LinuxGP;{DEBIAN};3;10;57;WQL;"));
        assert!(err(&format!(r"1;3;12;57;SQL;root\LinuxGP;{DEBIAN};")).contains("not WQL"));
    }

    #[test]
    fn gpmc_filter_for_another_distro_does_not_match() {
        let queries = parse_parm2(&format!(r"1;3;12;57;WQL;root\LinuxGP;{DEBIAN};")).unwrap();
        assert_eq!(evaluate(&queries, &facts()), Ok(false));
        let queries = parse_parm2(&format!(r"1;3;12;57;WQL;root\LinuxGP;{};", DEBIAN.replace("debian", "ubuntu"))).unwrap();
        assert_eq!(evaluate(&queries, &facts()), Ok(true));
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
    fn like_patterns() {
        for (value, pattern, want) in [
            ("ubuntu", "ubuntu", true),
            ("Ubuntu", "uBUNTU", true),
            ("ubuntu", "ub%", true),
            ("ubuntu", "%tu", true),
            ("ubuntu", "%bun%", true),
            ("ubuntu", "u_unt_", true),
            ("ubuntu", "u_unt", false),
            ("ubuntu", "%%", true),
            ("", "%", true),
            ("", "_", false),
            ("", "", true),
            ("x", "", false),
            ("abcbc", "a%bc", true),
            ("abcbd", "a%bc", false),
            ("aXbXc", "a%b%c", true),
            ("ab", "a%_", true),
            ("a", "a%_", false),
        ] {
            assert_eq!(like(value, pattern), want, "{value:?} LIKE {pattern:?}");
        }
    }

    /// harden-fuzz AC3. Found by the wmi fuzz target: a LIKE pattern with a run of `%` took
    /// exponential time (an 87-byte query ran past the fuzzer's 10 s timeout).
    #[test]
    fn fuzz_regression_like_with_many_wildcards_is_fast() {
        let f: BTreeMap<String, String> = [("PrettyName".to_string(), "Ubuntu 24.04.1 LTS (Noble Numbat) on a long host name".to_string())].into();
        let q = |w: &str| evaluate_query(&format!("SELECT * FROM LinuxGP_OperatingSystem WHERE {w}"), &f);
        let start = std::time::Instant::now();
        assert_eq!(q(&format!("PrettyName LIKE '{}x'", "%".repeat(24))), Ok(false));
        assert_eq!(q(&format!("PrettyName LIKE '{}e'", "%".repeat(100_000))), Ok(true));
        assert_eq!(q(&format!("PrettyName LIKE '{}'", "%_".repeat(60))), Ok(false));
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "took {:?}", start.elapsed());
    }

    /// harden-fuzz AC3. Found by the wmi fuzz target: deeply nested NOT or parentheses in a
    /// WHERE clause overflowed the stack (an abort, not an error).
    #[test]
    fn fuzz_regression_deep_nesting_is_an_error() {
        let f = facts();
        let q = |w: String| evaluate_query(&format!("SELECT * FROM LinuxGP_OperatingSystem WHERE {w}"), &f);
        let deep = 200_000;
        assert!(q(format!("{}ID = 'ubuntu'", "NOT ".repeat(deep))).unwrap_err().contains("nested"));
        assert!(q(format!("{}ID = 'ubuntu'{}", "(".repeat(deep), ")".repeat(deep))).unwrap_err().contains("nested"));
        // Up to the limit, nesting still evaluates.
        assert_eq!(q(format!("{}ID = 'ubuntu'", "NOT ".repeat(MAX_NESTING))), Ok(true));
        assert_eq!(q(format!("{}ID = 'ubuntu'{}", "(".repeat(MAX_NESTING), ")".repeat(MAX_NESTING))), Ok(true));
        assert_eq!(q(format!("NOT ({}ID = 'ubuntu'{})", "(".repeat(MAX_NESTING - 2), ")".repeat(MAX_NESTING - 2))), Ok(false));
    }

    #[test]
    fn windows_filters_do_not_match_linux() {
        let q = vec![WmiQuery { namespace: r"root\CIMv2".into(), query: "SELECT * FROM Win32_OperatingSystem".into() }];
        assert!(evaluate(&q, &facts()).is_err());
        assert_eq!(evaluate(&[], &facts()), Ok(true));
    }
}
