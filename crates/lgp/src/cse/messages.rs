//! Messages and banners -> `/etc/issue`, `/etc/issue.net`, `/etc/motd`.
//! The distribution's originals are restored when the policies are removed.

use super::{Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use anyhow::Result;
use lgp_core::gpo::Scope;

pub struct Messages;

impl Cse for Messages {
    fn id(&self) -> &'static str {
        "messages"
    }
    fn name(&self) -> &'static str {
        "Messages and Banners"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut desired = Vec::new();
        let p = s.policy("LogonBanner");
        if p.enabled() {
            let text = p.lines("Text").join("\n");
            // agetty expands backslash escapes in /etc/issue.
            desired.push(DesiredFile::new("/etc/issue", format!("{}\n\n", text.replace('\\', "\\\\")), 0o644));
            desired.push(DesiredFile::new("/etc/issue.net", format!("{text}\n"), 0o644));
        }
        let p = s.policy("Motd");
        if p.enabled() {
            desired.push(DesiredFile::new("/etc/motd", format!("{}\n", p.lines("Text").join("\n")), 0o644));
        }
        ctx.sync_files(&desired)?;
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};

    #[test]
    fn replaces_and_restores_originals() {
        let mut h = Harness::new();
        h.put("/etc/issue", "Ubuntu \\n \\l\n");
        h.enable("LogonBanner", &[("Text", Val::Lines(&["AUTHORIZED USE ONLY", "C:\\ is not here"]))]);
        h.enable("Motd", &[("Text", Val::Lines(&["Welcome"]))]);
        h.run(&Messages);
        assert_eq!(h.file("/etc/issue").unwrap(), "AUTHORIZED USE ONLY\nC:\\\\ is not here\n\n");
        assert_eq!(h.file("/etc/issue.net").unwrap(), "AUTHORIZED USE ONLY\nC:\\ is not here\n");
        assert_eq!(h.file("/etc/motd").unwrap(), "Welcome\n");
        h.clear();
        h.run(&Messages);
        assert_eq!(h.file("/etc/issue").unwrap(), "Ubuntu \\n \\l\n");
        assert!(h.file("/etc/motd").is_none());
    }

    /// Fedora ships `/etc/issue -> ../usr/lib/issue` (and issue.net): the
    /// banner replaces the links with files, the Motd in the same refresh
    /// applies, and removing the policy puts the links back (putback-symlink
    /// AC2, #171), so a package update of the vendor files shows again. The
    /// vendor files are never written.
    #[test]
    fn symlinked_issue_files_as_on_fedora_are_replaced() {
        let mut h = Harness::new();
        h.put("/usr/lib/issue", "\\S\nKernel \\r on \\m\n");
        h.put("/usr/lib/issue.net", "\\S\n");
        for f in ["issue", "issue.net"] {
            std::fs::create_dir_all(h.sys.path("/etc")).unwrap();
            std::os::unix::fs::symlink(format!("../usr/lib/{f}"), h.sys.path(format!("/etc/{f}"))).unwrap();
        }
        h.enable("LogonBanner", &[("Text", Val::Lines(&["AUTHORIZED USE ONLY"]))]);
        h.enable("Motd", &[("Text", Val::Lines(&["Welcome"]))]);
        let r = h.run(&Messages);
        assert_eq!(r.status, crate::cse::CseStatus::Ok, "{r:?}");
        assert_eq!(h.file("/etc/issue").unwrap(), "AUTHORIZED USE ONLY\n\n");
        assert_eq!(h.file("/etc/motd").unwrap(), "Welcome\n");
        assert!(std::fs::symlink_metadata(h.sys.path("/etc/issue")).unwrap().is_file());
        assert_eq!(h.file("/usr/lib/issue").unwrap(), "\\S\nKernel \\r on \\m\n", "the vendor file is untouched");
        h.clear();
        let r = h.run(&Messages);
        assert_eq!(r.status, crate::cse::CseStatus::Ok, "{r:?}");
        for f in ["issue", "issue.net"] {
            let link = std::fs::read_link(h.sys.path(format!("/etc/{f}"))).unwrap_or_else(|e| panic!("/etc/{f} is a link again: {e}"));
            assert_eq!(link, std::path::Path::new(&format!("../usr/lib/{f}")));
        }
        assert_eq!(h.file("/usr/lib/issue").unwrap(), "\\S\nKernel \\r on \\m\n", "the vendor file is untouched");
        assert_eq!(h.file("/usr/lib/issue.net").unwrap(), "\\S\n");
    }
}
