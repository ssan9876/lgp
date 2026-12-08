//! Environment variables and proxy -> `/etc/profile.d/lgp-environment.sh`
//! (login shells) and `/etc/environment.d/90-lgp.conf` (systemd user sessions).

use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::sh_quote;
use anyhow::Result;
use lgp_core::gpo::Scope;

pub const PROFILE: &str = "/etc/profile.d/lgp-environment.sh";
pub const ENVIRONMENT_D: &str = "/etc/environment.d/90-lgp.conf";

pub struct Environment;

fn valid_var(n: &str) -> bool {
    n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn envd_quote(v: &str) -> String {
    let mut o = String::from("\"");
    for c in v.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('"');
    o
}

impl Cse for Environment {
    fn id(&self) -> &'static str {
        "environment"
    }
    fn name(&self) -> &'static str {
        "Environment"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut vars: Vec<(String, String)> = Vec::new();
        let p = s.policy("EnvironmentVariables");
        if p.enabled() {
            for (k, v) in p.pairs("Variables") {
                if valid_var(&k) && !v.contains('\n') {
                    vars.push((k, v));
                } else {
                    ctx.warnings.push(format!("ignored invalid variable {k:?}"));
                }
            }
        }
        let p = s.policy("Proxy");
        if p.enabled() {
            for (name, elem) in [("http_proxy", "HttpProxy"), ("https_proxy", "HttpsProxy"), ("no_proxy", "NoProxy")] {
                let v = p.text(elem);
                if !v.trim().is_empty() {
                    vars.push((name.to_owned(), v.trim().to_owned()));
                    vars.push((name.to_ascii_uppercase(), v.trim().to_owned()));
                }
            }
        }
        let desired = if vars.is_empty() {
            Vec::new()
        } else {
            let profile: String = vars.iter().map(|(k, v)| format!("export {k}={}\n", sh_quote(v))).collect();
            let envd: String = vars.iter().map(|(k, v)| format!("{k}={}\n", envd_quote(v))).collect();
            vec![
                DesiredFile::new(PROFILE, format!("{}{profile}", header("#", "environment variables")), 0o644),
                DesiredFile::new(ENVIRONMENT_D, format!("{}{envd}", header("#", "environment variables")), 0o644),
            ]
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
    fn writes_both_files() {
        let mut h = Harness::new();
        h.enable("EnvironmentVariables", &[("Variables", Val::Pairs(&[("COMPANY", "Acme's \"Corp\" $x"), ("1BAD", "x")]))]);
        h.enable("Proxy", &[("HttpProxy", Val::Str("http://proxy:3128")), ("HttpsProxy", Val::Str(""))]);
        let r = h.run(&Environment);
        assert_eq!(r.warnings.len(), 1);
        let prof = h.file(PROFILE).unwrap();
        assert!(prof.contains("export COMPANY='Acme'\\''s \"Corp\" $x'\n"));
        assert!(prof.contains("export http_proxy='http://proxy:3128'\nexport HTTP_PROXY='http://proxy:3128'\n"));
        assert!(prof.contains("export no_proxy='localhost,127.0.0.1,::1'\n"));
        assert!(!prof.contains("https_proxy"));
        assert!(h.file(ENVIRONMENT_D).unwrap().contains("COMPANY=\"Acme's \\\"Corp\\\" \\$x\"\n"));
        h.clear();
        h.run(&Environment);
        assert!(h.file(PROFILE).is_none() && h.file(ENVIRONMENT_D).is_none());
    }
}
