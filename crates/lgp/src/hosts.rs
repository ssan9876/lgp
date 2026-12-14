//! The host's own line in /etc/hosts, at `lgp join` and `lgp leave`.
//!
//! sshd accepts Kerberos (GSSAPI) only for `host/<the host name as it
//! resolves>` while GSSAPIStrictAcceptorCheck is on (its default), and the
//! keytab adcli writes holds `host/<FQDN>`. A cloud image with a short host
//! name maps it to 127.0.1.1 (Ubuntu) or 127.0.0.1 (Rocky) without the FQDN,
//! so the name resolves to itself and sshd refuses every Kerberos login. A
//! lookup returns the first name of the line it finds, so join puts the FQDN
//! first on that line and records the line before and after; leave puts back
//! exactly that line, and only while it is still as join wrote it. The
//! acceptor check stays on: turning it off would accept a ticket for any
//! principal in the keytab.

use crate::sys::Sys;
use anyhow::Result;
use serde::{Deserialize, Serialize};

pub const HOSTS: &str = "/etc/hosts";

/// A line of /etc/hosts as it was and as join wrote it, without its line ending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEdit {
    pub original: String,
    pub written: String,
}

/// Where the names of a hosts line start, and the names (a comment cut off);
/// `None` for a line with no name.
fn names(line: &str) -> Option<(usize, Vec<&str>)> {
    let content = line.split('#').next().unwrap_or_default();
    let addr = content.trim_start();
    let addr_end = (content.len() - addr.len()) + addr.find(char::is_whitespace)?;
    let rest = &content[addr_end..];
    let names: Vec<&str> = rest.split_whitespace().collect();
    (!names.is_empty()).then_some((addr_end + rest.len() - rest.trim_start().len(), names))
}

/// `hosts` with `fqdn` put first on the host's own line, and the edit. The
/// line is the first that names `short` (the one a lookup finds), when its
/// first name is `short`. `None` when no line names it, that line starts with
/// another name (the FQDN already, or `localhost`: not the host's own line,
/// left alone).
pub fn with_fqdn_first(hosts: &str, short: &str, fqdn: &str) -> Option<(String, HostsEdit)> {
    let mut start = 0;
    for line in hosts.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if let Some((first_at, names)) = names(text).filter(|(_, n)| n.iter().any(|n| n.eq_ignore_ascii_case(short))) {
            if !names[0].eq_ignore_ascii_case(short) {
                return None;
            }
            let edit = HostsEdit { original: text.to_owned(), written: format!("{}{fqdn} {}", &text[..first_at], &text[first_at..]) };
            return Some((format!("{}{}{}", &hosts[..start], edit.written, &hosts[start + text.len()..]), edit));
        }
        start += line.len();
    }
    None
}

/// `hosts` with the line join wrote put back as it was; `None` when no line is
/// as join wrote it: a line another program or the admin rewrote is theirs,
/// and lgp does not guess what to put back there.
pub fn without_edit(hosts: &str, edit: &HostsEdit) -> Option<String> {
    let mut start = 0;
    for line in hosts.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if text == edit.written {
            return Some(format!("{}{}{}", &hosts[..start], edit.original, &hosts[start + text.len()..]));
        }
        start += line.len();
    }
    None
}

/// /etc/hosts's mode, kept when it is rewritten.
fn mode(sys: &Sys) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(sys.path(HOSTS)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644)
}

/// Join's step: `short` resolves to `fqdn` (see the module). Returns the edit
/// to record, `None` when nothing was changed.
pub fn put_fqdn_first(sys: &Sys, short: &str, fqdn: &str) -> Result<Option<HostsEdit>> {
    let Some((new, edit)) = sys.read_string_opt(HOSTS)?.and_then(|h| with_fqdn_first(&h, short, fqdn)) else { return Ok(None) };
    sys.write_file(HOSTS, new.as_bytes(), mode(sys))?;
    Ok(Some(edit))
}

/// Leave's step: puts back the line join changed. `false` when it is no
/// longer as join wrote it: then /etc/hosts is left as it is.
pub fn put_back(sys: &Sys, edit: &HostsEdit) -> Result<bool> {
    let Some(old) = sys.read_string_opt(HOSTS)?.and_then(|h| without_edit(&h, edit)) else { return Ok(false) };
    sys.write_file(HOSTS, old.as_bytes(), mode(sys))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FQDN: &str = "lgp-ubu24.corp.example.com";

    /// The new text, the edited line as written, and leave's text from it.
    fn edited(hosts: &str) -> Option<(String, String, String)> {
        let (new, edit) = with_fqdn_first(hosts, "lgp-ubu24", FQDN)?;
        let back = without_edit(&new, &edit).expect("leave finds the line join wrote");
        Some((new, edit.written, back))
    }

    /// BUG-12 AC1, AC3: Ubuntu's cloud image (127.0.1.1) and Rocky's (127.0.0.1), tabs, no final
    /// newline, another case: the FQDN goes first on the host's own line, the
    /// rest byte for byte; leave gives back the file byte for byte.
    #[test]
    fn the_fqdn_goes_first_on_the_hosts_own_line_and_comes_off_exactly() {
        let ubuntu = "127.0.0.1 localhost\n127.0.1.1 lgp-ubu24 lgp-ubu24\n\n# IPv6\n::1 ip6-localhost ip6-loopback\n";
        let (new, written, back) = edited(ubuntu).unwrap();
        assert_eq!(new, ubuntu.replace("127.0.1.1 lgp-ubu24", &format!("127.0.1.1 {FQDN} lgp-ubu24")));
        assert_eq!(written, format!("127.0.1.1 {FQDN} lgp-ubu24 lgp-ubu24"));
        assert_eq!(back, ubuntu);

        let rocky = "127.0.0.1 lgp-ubu24 lgp-ubu24\n127.0.0.1 localhost.localdomain localhost\n::1 localhost6\n";
        let (new, _, back) = edited(rocky).unwrap();
        assert!(new.starts_with(&format!("127.0.0.1 {FQDN} lgp-ubu24 lgp-ubu24\n127.0.0.1 localhost.localdomain")), "{new}");
        assert_eq!(back, rocky);

        for hosts in ["127.0.1.1\tLGP-UBU24\t# cloud-init\n", "  127.0.1.1   lgp-ubu24", "127.0.1.1 lgp-ubu24\r\n::1 localhost\r\n"] {
            let (new, written, back) = edited(hosts).unwrap();
            assert!(new.contains(&format!("{FQDN} ")) && new.len() == hosts.len() + FQDN.len() + 1, "{hosts:?} -> {new:?}");
            assert_eq!(names(&written).unwrap().1[0], FQDN, "{written:?}");
            assert_eq!(back, hosts);
        }
    }

    /// BUG-12 AC2: no line for the host, the FQDN first already, the name only on another
    /// name's line, or only in a comment: nothing is changed.
    #[test]
    fn other_hosts_files_are_left_alone() {
        for hosts in [
            "127.0.0.1 localhost\n::1 localhost\n",
            &format!("127.0.1.1 {FQDN} lgp-ubu24\n"),
            &format!("127.0.1.1 {} lgp-ubu24\n", FQDN.to_ascii_uppercase()),
            "127.0.0.1 localhost lgp-ubu24\n127.0.1.1 lgp-ubu24\n",
            "# 127.0.1.1 lgp-ubu24\n127.0.1.1 other # lgp-ubu24\n",
            "127.0.1.1 lgp-ubu24x lgp\n",
            "",
        ] {
            assert_eq!(with_fqdn_first(hosts, "lgp-ubu24", FQDN), None, "{hosts:?}");
        }
    }

    /// BUG-12 AC3: leave puts back only a line still as join wrote it.
    #[test]
    fn a_line_changed_since_is_not_put_back() {
        let (new, edit) = with_fqdn_first("127.0.1.1 lgp-ubu24\n", "lgp-ubu24", FQDN).unwrap();
        assert_eq!(without_edit(&new.replace("127.0.1.1", "127.0.1.2"), &edit), None);
        assert_eq!(without_edit("127.0.1.1 lgp-ubu24\n", &edit), None, "cloud-init wrote the file again");
        // The line moved: still found, the rest kept.
        let moved = format!("10.0.0.5 nas\n{}\n", edit.written);
        assert_eq!(without_edit(&moved, &edit).unwrap(), "10.0.0.5 nas\n127.0.1.1 lgp-ubu24\n");
    }

    /// BUG-12 AC3: the steps on a computer: the mode is kept, and a computer without
    /// /etc/hosts is left alone.
    #[test]
    fn join_and_leave_steps_keep_the_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, sys, _fake) = crate::sys::testing::sys();
        assert_eq!(put_fqdn_first(&sys, "lgp-ubu24", FQDN).unwrap(), None, "no /etc/hosts");
        sys.write_file(HOSTS, b"127.0.1.1 lgp-ubu24\n", 0o640).unwrap();
        let edit = put_fqdn_first(&sys, "lgp-ubu24", FQDN).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), format!("127.0.1.1 {FQDN} lgp-ubu24\n"));
        assert_eq!(put_fqdn_first(&sys, "lgp-ubu24", FQDN).unwrap(), None, "a second join changes nothing");
        assert!(put_back(&sys, &edit).unwrap());
        assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), "127.0.1.1 lgp-ubu24\n");
        assert_eq!(std::fs::metadata(sys.path(HOSTS)).unwrap().permissions().mode() & 0o7777, 0o640);
        assert!(!put_back(&sys, &edit).unwrap(), "already put back");
    }
}
