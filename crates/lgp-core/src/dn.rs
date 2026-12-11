//! Distinguished-name helpers.

/// Splits a DN into its RDNs (`["CN=x", "OU=y", "DC=corp"]`), honoring `\,` escapes.
/// The spaces (U+0020) around each RDN are dropped, but not an escaped one
/// (`OU=a\ `); other whitespace, such as U+00A0, is part of the value.
pub fn split_dn(dn: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for c in dn.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
        } else if c == '\\' {
            cur.push(c);
            escaped = true;
        } else if c == ',' {
            out.push(trim_rdn(&cur).to_owned());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim_matches(' ').is_empty() {
        out.push(trim_rdn(&cur).to_owned());
    }
    out
}

/// `rdn` without the spaces (U+0020, the only space RFC 4514 escapes) around
/// it, keeping a trailing space that a backslash escapes (part of the value).
fn trim_rdn(rdn: &str) -> &str {
    let rdn = rdn.trim_start_matches(' ');
    let trimmed = rdn.trim_end_matches(' ');
    let backslashes = trimmed.len() - trimmed.trim_end_matches('\\').len();
    if backslashes % 2 == 1 && trimmed.len() < rdn.len() {
        &rdn[..trimmed.len() + 1]
    } else {
        trimmed
    }
}

fn rdn_type(rdn: &str) -> String {
    rdn.split_once('=').map(|(t, _)| t.trim().to_ascii_uppercase()).unwrap_or_default()
}

/// The OUs containing `object_dn`, root-most first: the order GPOs are applied.
pub fn ou_chain(object_dn: &str) -> Vec<String> {
    let rdns = split_dn(object_dn);
    let mut chain: Vec<String> = (1..rdns.len()).filter(|&i| rdn_type(&rdns[i]) == "OU").map(|i| rdns[i..].join(",")).collect();
    chain.reverse();
    chain
}

/// `DC=corp,DC=example,DC=com` for any DN inside that domain.
pub fn domain_dn(dn: &str) -> String {
    split_dn(dn).into_iter().filter(|r| rdn_type(r) == "DC").collect::<Vec<_>>().join(",")
}

/// `corp.example.com` -> `DC=corp,DC=example,DC=com`.
pub fn domain_to_dn(domain: &str) -> String {
    domain.trim_end_matches('.').split('.').map(|p| format!("DC={p}")).collect::<Vec<_>>().join(",")
}

/// `DC=corp,DC=example,DC=com` -> `corp.example.com`.
pub fn dn_to_domain(dn: &str) -> String {
    split_dn(dn).into_iter().filter(|r| rdn_type(r) == "DC").filter_map(|r| r.split_once('=').map(|(_, v)| v.to_owned())).collect::<Vec<_>>().join(".")
}

/// Escapes a value for use inside an LDAP search filter (RFC 4515).
pub fn escape_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ou_chain_is_root_first_and_skips_containers() {
        let dn = "CN=LINUX01,OU=Web,OU=Servers\\, Linux,CN=Stuff,OU=Corp,DC=corp,DC=example,DC=com";
        assert_eq!(
            ou_chain(dn),
            vec![
                "OU=Corp,DC=corp,DC=example,DC=com",
                "OU=Servers\\, Linux,CN=Stuff,OU=Corp,DC=corp,DC=example,DC=com",
                "OU=Web,OU=Servers\\, Linux,CN=Stuff,OU=Corp,DC=corp,DC=example,DC=com",
            ]
        );
        assert!(ou_chain("CN=PC,CN=Computers,DC=corp,DC=com").is_empty());
    }

    /// An escaped trailing space is part of the value; unescaped ones around
    /// an RDN are not, and an escaped backslash escapes no space.
    #[test]
    fn an_escaped_trailing_space_stays() {
        assert_eq!(split_dn("CN=x, OU=a\\ ,DC=corp "), ["CN=x", "OU=a\\ ", "DC=corp"]);
        assert_eq!(split_dn("OU=a\\\\ ,DC=corp"), ["OU=a\\\\", "DC=corp"]);
        assert_eq!(split_dn("CN=x,OU=a\\ "), ["CN=x", "OU=a\\ "]);
        assert_eq!(ou_chain("CN=x,OU=a\\ ,DC=corp,DC=com"), ["OU=a\\ ,DC=corp,DC=com"]);
    }

    /// Only U+0020 is trimmed: a no-break space (U+00A0) at either end of a
    /// value is part of the name, as in Active Directory.
    #[test]
    fn a_no_break_space_stays() {
        assert_eq!(split_dn("CN=x,OU=Linux\u{a0},DC=corp"), ["CN=x", "OU=Linux\u{a0}", "DC=corp"]);
        assert_eq!(split_dn("CN=x, OU=\u{a0}Linux ,DC=corp"), ["CN=x", "OU=\u{a0}Linux", "DC=corp"]);
        assert_eq!(split_dn("OU=Linux\u{a0}"), ["OU=Linux\u{a0}"]);
        assert_eq!(split_dn("\u{a0}"), ["\u{a0}"]);
        assert_eq!(ou_chain("CN=x,OU=Linux\u{a0},DC=corp"), ["OU=Linux\u{a0},DC=corp"]);
    }

    #[test]
    fn domain_conversions() {
        assert_eq!(domain_to_dn("corp.example.com"), "DC=corp,DC=example,DC=com");
        assert_eq!(dn_to_domain("CN=x,OU=y,DC=corp,DC=example,DC=com"), "corp.example.com");
        assert_eq!(domain_dn("CN=x,OU=y,DC=corp,DC=com"), "DC=corp,DC=com");
    }

    #[test]
    fn filter_escaping() {
        assert_eq!(escape_filter("a*(b)\\"), "a\\2a\\28b\\29\\5c");
    }
}
