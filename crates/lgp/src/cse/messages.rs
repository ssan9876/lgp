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
}
