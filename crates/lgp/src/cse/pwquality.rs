//! Local account password quality -> `/etc/security/pwquality.conf.d/90-lgp.conf`.

use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use anyhow::Result;
use lgp_core::gpo::Scope;

pub const FILE: &str = "/etc/security/pwquality.conf.d/90-lgp.conf";

pub struct PasswordQuality;

impl Cse for PasswordQuality {
    fn id(&self) -> &'static str {
        "pwquality"
    }
    fn name(&self) -> &'static str {
        "Local Account Security"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let p = ctx.settings.policy("PasswordQuality");
        let desired = if p.enabled() {
            let mut body = format!(
                "minlen = {}\nminclass = {}\nmaxrepeat = {}\ndictcheck = {}\n",
                p.decimal("MinLength"),
                p.decimal("MinClasses"),
                p.decimal("MaxRepeat"),
                u8::from(p.bool("DictionaryCheck"))
            );
            if p.bool("EnforceForRoot") {
                body.push_str("enforce_for_root\n");
            }
            vec![DesiredFile::new(FILE, format!("{}{body}", header("#", "password quality for local accounts")), 0o644)]
        } else {
            Vec::new()
        };
        ctx.sync_files(&desired)?;
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};

    #[test]
    fn defaults_and_values() {
        let mut h = Harness::new();
        h.enable("PasswordQuality", &[("MinLength", Val::Num(16)), ("EnforceForRoot", Val::Num(1))]);
        h.run(&PasswordQuality);
        let f = h.file(FILE).unwrap();
        assert!(f.contains("minlen = 16\nminclass = 3\nmaxrepeat = 3\ndictcheck = 1\nenforce_for_root\n"));
    }
}
