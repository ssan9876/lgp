//! Environment variables and proxy, made visible to every new process like a
//! Windows system environment variable:
//! - `/etc/profile.d/lgp-environment.sh`: login shells;
//! - `/etc/environment.d/99-lgp.conf`: systemd user managers and their services.
//!   Named to sort after Ubuntu's `99-environment.conf` (a link to
//!   `/etc/environment`, whose `PATH` would otherwise replace lgp's) and before
//!   `990-snapd.conf` (`-` sorts before `0`); `90-lgp.conf` from older versions
//!   is removed;
//! - `/etc/lgp/environment`: every PAM session (ssh commands, su, login, cron),
//!   read by the `pam_env` line of lgp's PAM profile ([`crate::units::PAM_ENV_LINE`]);
//! - `/etc/systemd/system.conf.d/90-lgp.conf`: system services started after the
//!   refresh (`DefaultEnvironment=`; running services keep their environment until
//!   restarted, as on Windows).
//!
//! The system variables of Environment preferences ([`super::gpp::environment`])
//! are written here too, before the policy's: a variable both set takes the
//! policy's value, as on Windows, where policy is applied after preferences.

use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::{sh_quote, Cmd};
use anyhow::Result;
use lgp_core::gpo::Scope;

pub const PROFILE: &str = "/etc/profile.d/lgp-environment.sh";
pub const ENVIRONMENT_D: &str = "/etc/environment.d/99-lgp.conf";
/// Where older lgp versions wrote [`ENVIRONMENT_D`].
pub const OLD_ENVIRONMENT_D: &str = "/etc/environment.d/90-lgp.conf";
/// pam_env's `envfile` for lgp. Join leaves a comment-only file here so pam_env
/// does not log a missing file at every session; leave deletes it.
pub const PAM_ENV_FILE: &str = "/etc/lgp/environment";
pub const SYSTEMD_CONF: &str = "/etc/systemd/system.conf.d/90-lgp.conf";

pub struct Environment;

pub fn valid_var(n: &str) -> bool {
    n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// environment.d(5): double-quoted, with `\`, `"` and `` ` `` backslash-escaped. The
/// generator expands `$VAR` after unquoting, so a backslash does not protect `$`:
/// `$$` is its literal dollar. No `%` specifiers are expanded there.
fn envd_quote(v: &str) -> String {
    let mut o = String::from("\"");
    for c in v.chars() {
        match c {
            '"' | '\\' | '`' => o.push('\\'),
            '$' => o.push('$'),
            _ => {}
        }
        o.push(c);
    }
    o.push('"');
    o
}

/// A pam_env `envfile` line, or None if the value cannot be carried. pam_env cuts
/// a line at the first `#` (even inside quotes) and has no escapes; a value it
/// finds wrapped in quotes loses only the first and last character, so every
/// value is written as `KEY="value"` and is read back as is, `$`, quotes and
/// spaces included (the file is not expanded).
fn pam_env_line(k: &str, v: &str) -> Option<String> {
    (!v.contains('#')).then(|| format!("{k}=\"{v}\"\n"))
}

/// One `DefaultEnvironment=` word for systemd: double-quoted, with `\` and `"`
/// C-escaped. systemd expands `%` specifiers there (systemd-system.conf(5), v248+),
/// so `%` is written `%%`; `$` is not expanded.
fn systemd_word(k: &str, v: &str) -> String {
    let mut o = String::from("\"");
    for c in format!("{k}={v}").chars() {
        match c {
            '"' | '\\' => o.push('\\'),
            '%' => o.push('%'),
            _ => {}
        }
        o.push(c);
    }
    o.push('"');
    o
}

/// Contents of [`PAM_ENV_FILE`] while no variable is set by policy.
pub fn pam_env_placeholder() -> String {
    header("#", "environment variables for PAM sessions; none are set by policy")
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
        // A tab is fine in every format; other control characters (newlines) are not.
        let printable = |v: &str| !v.chars().any(|c| c.is_control() && c != '\t');
        let p = s.policy("EnvironmentVariables");
        if p.enabled() {
            for (k, v) in p.pairs("Variables") {
                if valid_var(&k) && printable(&v) {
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
                let v = v.trim();
                if v.is_empty() {
                    continue;
                }
                if !printable(v) {
                    ctx.warnings.push(format!("ignored invalid {name} value {v:?}"));
                    continue;
                }
                vars.push((name.to_owned(), v.to_owned()));
                vars.push((name.to_ascii_uppercase(), v.to_owned()));
            }
        }
        // Preferences first; the policy wins for a variable both set.
        let mut prefs = Vec::new();
        for (k, v) in super::gpp::environment::system_variables(ctx.sys, ctx.state)? {
            if vars.iter().any(|(p, _)| *p == k) {
                ctx.warnings.push(format!("{k} is set by an Environment preference item and by policy: the policy's value is used"));
            } else if !valid_var(&k) || !printable(&v) {
                ctx.warnings.push(format!("ignored invalid preference variable {k:?}"));
            } else {
                prefs.push((k, v));
            }
        }
        prefs.append(&mut vars);
        let vars = prefs;
        let desired = if vars.is_empty() {
            Vec::new()
        } else {
            let profile: String = vars.iter().map(|(k, v)| format!("export {k}={}\n", sh_quote(v))).collect();
            let envd: String = vars.iter().map(|(k, v)| format!("{k}={}\n", envd_quote(v))).collect();
            let mut pam = String::new();
            for (k, v) in &vars {
                match pam_env_line(k, v) {
                    Some(line) => pam.push_str(&line),
                    None => {
                        ctx.warnings.push(format!("{k} contains '#', which pam_env reads as a comment: it is not set for ssh commands and other PAM sessions"))
                    }
                }
            }
            let words: Vec<String> = vars.iter().map(|(k, v)| systemd_word(k, v)).collect();
            let what = "environment variables";
            vec![
                DesiredFile::new(PROFILE, format!("{}{profile}", header("#", what)), 0o644),
                DesiredFile::new(ENVIRONMENT_D, format!("{}{envd}", header("#", what)), 0o644),
                DesiredFile::new(PAM_ENV_FILE, format!("{}{pam}", header("#", "environment variables for PAM sessions")), 0o644),
                DesiredFile::new(SYSTEMD_CONF, format!("{}[Manager]\nDefaultEnvironment={}\n", header("#", what), words.join(" ")), 0o644),
            ]
        };
        // Older versions wrote 90-lgp.conf (sorted before Ubuntu's 99-environment.conf,
        // whose PATH won). A managed one is released by sync_files; one the state lost
        // is removed if lgp wrote it.
        if !ctx.state.files.contains_key(OLD_ENVIRONMENT_D)
            && ctx.sys.read_string_opt(OLD_ENVIRONMENT_D)?.is_some_and(|t| t.starts_with("# Managed by Linux Group Policy"))
        {
            ctx.sys.remove_file(OLD_ENVIRONMENT_D)?;
            ctx.changes.push(format!("removed {OLD_ENVIRONMENT_D}"));
        }
        let before = ctx.sys.read_opt(SYSTEMD_CONF)?;
        ctx.sync_files(&desired)?;
        if ctx.sys.read_opt(SYSTEMD_CONF)? != before && ctx.sys.have("systemctl") {
            // The manager re-reads system.conf.d on reload: services started from now on get the variables.
            if let Err(e) = ctx.sys.exec_ok(Cmd::new("systemctl").arg("daemon-reload")) {
                ctx.warnings.push(format!("system services get the new environment after the next reboot: {e:#}"));
            }
        }
        Ok(Outcome::Applied)
    }
}

/// User Configuration > Linux > Environment > User environment variables:
/// written with the user's Environment preferences to their variable file
/// ([`super::gpp::environment::write_user_file`]), the policy's value winning
/// for a variable both set.
pub struct EnvironmentUser;

impl Cse for EnvironmentUser {
    fn id(&self) -> &'static str {
        "environment-user"
    }
    fn name(&self) -> &'static str {
        "Environment (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::NotApplicable("no user".into()));
        };
        // uid 0: root, or (lgp leave) a user that cannot be resolved; leave still
        // removes the user's file, which the state names.
        if (user.uid == 0 || user.name.chars().any(char::is_control)) && !ctx.target.leaving {
            return Ok(Outcome::NotApplicable("no user environment variables for root".into()));
        }
        let mut vars = Vec::new();
        let p = ctx.settings.policy("UserEnvironmentVariables");
        if p.enabled() {
            for (k, v) in p.pairs("Variables") {
                if valid_var(&k) && !v.chars().any(|c| c.is_control() && c != '\t') {
                    vars.push((k, v));
                } else {
                    ctx.warnings.push(format!("ignored invalid variable {k:?}"));
                }
            }
        }
        super::gpp::environment::write_user_file(ctx, user, &vars)?;
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::sys::testing::install;

    #[test]
    fn writes_every_file() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        h.enable("EnvironmentVariables", &[("Variables", Val::Pairs(&[("COMPANY", "Acme's \"Corp\" $x"), ("1BAD", "x")]))]);
        h.enable("Proxy", &[("HttpProxy", Val::Str("http://proxy:3128")), ("HttpsProxy", Val::Str(""))]);
        let r = h.run(&Environment);
        assert_eq!(r.warnings.len(), 1);
        let prof = h.file(PROFILE).unwrap();
        assert!(prof.contains("export COMPANY='Acme'\\''s \"Corp\" $x'\n"));
        assert!(prof.contains("export http_proxy='http://proxy:3128'\nexport HTTP_PROXY='http://proxy:3128'\n"));
        assert!(prof.contains("export no_proxy='localhost,127.0.0.1,::1'\n"));
        assert!(!prof.contains("https_proxy"));
        assert!(h.file(ENVIRONMENT_D).unwrap().contains("COMPANY=\"Acme's \\\"Corp\\\" $$x\"\n"));
        let pam = h.file(PAM_ENV_FILE).unwrap();
        assert!(pam.starts_with("# Managed by Linux Group Policy"));
        assert!(pam.contains("\nCOMPANY=\"Acme's \"Corp\" $x\"\nhttp_proxy=\"http://proxy:3128\"\nHTTP_PROXY=\"http://proxy:3128\"\n"), "{pam}");
        let sd = h.file(SYSTEMD_CONF).unwrap();
        assert!(sd.contains("\n[Manager]\nDefaultEnvironment=\"COMPANY=Acme's \\\"Corp\\\" $x\" \"http_proxy=http://proxy:3128\" "), "{sd}");
        assert!(sd.ends_with(" \"NO_PROXY=localhost,127.0.0.1,::1\"\n"), "{sd}");
        assert_eq!(h.fake.commands().iter().filter(|c| *c == "systemctl daemon-reload").count(), 1);

        // Unchanged: no reload.
        h.run(&Environment);
        assert_eq!(h.fake.commands().iter().filter(|c| *c == "systemctl daemon-reload").count(), 1);

        // Revert removes every file, and the manager forgets the variables.
        h.clear();
        h.run(&Environment);
        for f in [PROFILE, ENVIRONMENT_D, PAM_ENV_FILE, SYSTEMD_CONF] {
            assert!(h.file(f).is_none(), "{f} survived the revert");
        }
        assert_eq!(h.fake.commands().iter().filter(|c| *c == "systemctl daemon-reload").count(), 2);
    }

    /// Sorting: after Ubuntu's 99-environment.conf (its PATH would replace
    /// lgp's), before 990-snapd.conf; the older 90-lgp.conf goes on upgrade.
    #[test]
    fn environment_d_sorts_after_etc_environment() {
        let mut names = vec!["99-environment.conf", "990-snapd.conf", "60-flatpak.conf", ENVIRONMENT_D.rsplit('/').next().unwrap()];
        names.sort();
        assert_eq!(names, ["60-flatpak.conf", "99-environment.conf", "99-lgp.conf", "990-snapd.conf"]);

        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        // What an older lgp left: its file, managed by this CSE.
        h.put(OLD_ENVIRONMENT_D, "PATH=\"/old\"\n");
        h.state.files.insert(OLD_ENVIRONMENT_D.into(), crate::state::ManagedFile { owner: Environment.id().into(), backup: None, link: None });
        h.enable("EnvironmentVariables", &[("Variables", Val::Pairs(&[("COMPANY", "Acme")]))]);
        h.run(&Environment);
        assert!(h.file(OLD_ENVIRONMENT_D).is_none() && !h.state.files.contains_key(OLD_ENVIRONMENT_D));
        assert!(h.file(ENVIRONMENT_D).unwrap().contains("COMPANY=\"Acme\""));
        // An unmanaged leftover lgp wrote (state lost) goes too; someone else's stays.
        h.put(OLD_ENVIRONMENT_D, &format!("{}PATH=\"/old\"\n", header("#", "environment variables")));
        h.run(&Environment);
        assert!(h.file(OLD_ENVIRONMENT_D).is_none());
        h.put(OLD_ENVIRONMENT_D, "MINE=1\n");
        h.run(&Environment);
        assert!(h.file(OLD_ENVIRONMENT_D).is_some());
    }

    #[test]
    fn tricky_values_are_written_safely_or_left_out_with_a_warning() {
        let mut h = Harness::new();
        const VARS: &[(&str, &str)] = &[
            ("SPACES", " a  b "),
            ("EQ", "a=b;c"),
            ("HASH", "a#b"),
            ("BS", "C:\\dir\\"),
            ("Q", "\"quoted\""),
            ("TAB", "a\tb"),
            ("NL", "a\nb"),
            ("PCT", "%PATH%;http://u:p%40ss@proxy %H"),
            ("DOLLAR", "$HOME ${X}"),
        ];
        h.enable("EnvironmentVariables", &[("Variables", Val::Pairs(VARS))]);
        let r = h.run(&Environment);
        assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.contains("\"NL\"")));
        assert!(r.warnings.iter().any(|w| w.starts_with("HASH contains '#'")));
        // pam_env: no escapes and no expansion, so everything but '#' is written as is.
        let pam = h.file(PAM_ENV_FILE).unwrap();
        let body: Vec<&str> = pam.lines().filter(|l| !l.starts_with('#')).collect();
        // (The policy layer sorts the list by name and trims the values.)
        assert_eq!(
            body,
            [
                "BS=\"C:\\dir\\\"",
                "DOLLAR=\"$HOME ${X}\"",
                "EQ=\"a=b;c\"",
                "PCT=\"%PATH%;http://u:p%40ss@proxy %H\"",
                "Q=\"\"quoted\"\"",
                "SPACES=\"a  b\"",
                "TAB=\"a\tb\""
            ]
        );
        // '#' is only a comment at the start of a line in the other formats.
        assert!(h.file(PROFILE).unwrap().contains("export HASH='a#b'\n"));
        assert!(h.file(PROFILE).unwrap().contains("export DOLLAR='$HOME ${X}'\nexport EQ"));
        // environment.d: `$` doubled (the generator expands variables), `%` literal.
        assert!(h.file(ENVIRONMENT_D).unwrap().contains(
            "BS=\"C:\\\\dir\\\\\"\nDOLLAR=\"$$HOME $${X}\"\nEQ=\"a=b;c\"\nHASH=\"a#b\"\nPCT=\"%PATH%;http://u:p%40ss@proxy %H\"\nQ=\"\\\"quoted\\\"\"\n"
        ));
        // systemd: `%` doubled (specifiers), `$` literal.
        let sd = h.file(SYSTEMD_CONF).unwrap();
        assert!(
            sd.contains(
                "DefaultEnvironment=\"BS=C:\\\\dir\\\\\" \"DOLLAR=$HOME ${X}\" \"EQ=a=b;c\" \"HASH=a#b\" \"PCT=%%PATH%%;http://u:p%%40ss@proxy %%H\" \"Q=\\\"quoted\\\"\" \"SPACES=a  b\" \"TAB=a\tb\"\n"
            ),
            "{sd}"
        );
        assert!(!h.file(PROFILE).unwrap().contains("NL"));
        assert!(!h.fake.ran("systemctl"), "systemctl is not installed");
    }
}
