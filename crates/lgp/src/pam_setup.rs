//! PAM and NSS changes made by `lgp join`, and their undoing by `lgp leave`.
//!
//! A mistake here can lock every user out of the machine, so the rules are:
//! leave removes only what join added (the SSSD packages edit PAM and NSS
//! themselves when they are installed, before join can take a backup), and a
//! step that fails is reported, never skipped silently.

use crate::distro::{Distro, Family};
use crate::sys::{Cmd, Sys};
use crate::units;
use anyhow::Result;
use serde::{Deserialize, Serialize};

/// nsswitch.conf databases that join or the SSSD packages may add `sss` to.
const SSS_DATABASES: &[&str] = &["passwd", "group", "shadow", "services", "netgroup", "sudoers", "automount"];

/// pam-auth-update profiles join enables on Debian, with the file and module
/// that show a profile is on.
const DEBIAN_PROFILES: &[(&str, &str, &str)] =
    &[("sss", "/etc/pam.d/common-auth", "pam_sss.so"), ("mkhomedir", "/etc/pam.d/common-session", "pam_mkhomedir.so")];

const AUTHSELECT_PROFILE_DIR: &str = "/etc/authselect/custom/lgp";

/// What NSS and PAM looked like before join installed anything.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Before {
    /// nsswitch.conf databases that already listed `sss`.
    pub nsswitch_sss: Vec<String>,
    /// pam-auth-update profiles that were already enabled (Debian).
    pub pam_profiles: Vec<String>,
}

fn active_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with('#'))
}

/// Call before installing packages: libnss-sss and libpam-sss enable
/// themselves on install.
pub fn record_before(sys: &Sys, family: Family) -> Result<Before> {
    let ns = sys.read_string_opt("/etc/nsswitch.conf")?.unwrap_or_default();
    let nsswitch_sss = active_lines(&ns)
        .filter_map(|l| l.split_once(':'))
        .filter(|(db, rest)| SSS_DATABASES.contains(&db.trim()) && rest.split_whitespace().any(|w| w == "sss"))
        .map(|(db, _)| db.trim().to_owned())
        .collect();
    let mut pam_profiles = Vec::new();
    if family == Family::Debian {
        for (profile, file, module) in DEBIAN_PROFILES {
            let text = sys.read_string_opt(file)?.unwrap_or_default();
            if active_lines(&text).any(|l| l.contains(module)) {
                pam_profiles.push((*profile).to_owned());
            }
        }
    }
    Ok(Before { nsswitch_sss, pam_profiles })
}

/// On authselect systems PAM and nsswitch.conf belong to the selected profile
/// (nsswitch.conf is a symlink into it): edit them only through authselect.
pub fn uses_authselect(sys: &Sys, distro: &Distro) -> bool {
    distro.family == Family::RedHat && sys.have("authselect")
}

/// Adds `sss` to the passwd/group/shadow lines of nsswitch.conf if missing.
pub fn nsswitch_with_sss(text: &str) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            let key = l.split(':').next().unwrap_or("").trim();
            if ["passwd", "group", "shadow"].contains(&key) && !l.trim_start().starts_with('#') && !l.split_whitespace().any(|w| w == "sss") {
                changed = true;
                format!("{} sss", l.trim_end())
            } else {
                l.to_owned()
            }
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

/// Removes `sss` (and an action like `[NOTFOUND=return]` right after it) from
/// every database line except those in `keep`.
pub fn nsswitch_without_sss(text: &str, keep: &[String]) -> Option<String> {
    let mut changed = false;
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            let Some((key, rest)) = l.split_once(':') else { return l.to_owned() };
            let db = key.trim();
            if l.trim_start().starts_with('#') || !SSS_DATABASES.contains(&db) || keep.iter().any(|k| k == db) || !rest.split_whitespace().any(|w| w == "sss") {
                return l.to_owned();
            }
            changed = true;
            let mut words = Vec::new();
            let mut it = rest.split_whitespace().peekable();
            while let Some(w) = it.next() {
                if w == "sss" {
                    let _ = it.next_if(|n| n.starts_with('['));
                } else {
                    words.push(w);
                }
            }
            if words.is_empty() {
                words.push("files");
            }
            let pad = &rest[..rest.len() - rest.trim_start().len()];
            format!("{key}:{pad}{}", words.join(" "))
        })
        .collect();
    changed.then(|| out.join("\n") + "\n")
}

/// Appends lgp's session lines (pam_env for the Environment policy, then the
/// `lgp pam` hook) to an authselect profile file that lacks them; they land in
/// the session section, which comes last. None if nothing is missing or the
/// file is empty (not a profile file).
pub fn with_lgp_session_lines(text: &str) -> Option<String> {
    let has = |line: &str| text.lines().any(|l| l.split_whitespace().eq(line.split_whitespace()));
    let missing: Vec<&str> = [units::PAM_ENV_LINE, units::PAM_LINE].into_iter().filter(|l| !has(l)).collect();
    (!missing.is_empty() && !text.trim().is_empty()).then(|| format!("{}\n{}\n", text.trim_end(), missing.join("\n")))
}

/// Enables SSSD, home directory creation and the lgp session hook in PAM, the
/// way each distribution expects. Returns how it was done, for [`restore`].
pub fn configure(sys: &Sys, distro: &Distro) -> Result<String> {
    match distro.family {
        Family::Debian => {
            let _ = sys.exec(Cmd::new("pam-auth-update").args(["--enable", "sss", "mkhomedir", "lgp"]));
            Ok("debian".into())
        }
        Family::RedHat if uses_authselect(sys, distro) => {
            let previous = sys.query(Cmd::new("authselect").args(["current", "--raw"]))?;
            let previous = if previous.ok() { previous.stdout.trim().to_owned() } else { String::new() };
            let _ = sys.exec(Cmd::new("authselect").args(["create-profile", "lgp", "-b", "sssd", "--symlink-meta", "--symlink-nsswitch", "--symlink-dconf"]));
            if !sys.dry_run {
                for f in ["system-auth", "password-auth"] {
                    let p = format!("{AUTHSELECT_PROFILE_DIR}/{f}");
                    let text = sys.read_string_opt(&p)?.unwrap_or_default();
                    if let Some(new) = with_lgp_session_lines(&text) {
                        sys.write_file(&p, new.as_bytes(), 0o644)?;
                    }
                }
            }
            sys.exec_ok(Cmd::new("authselect").args(["select", "custom/lgp", "with-mkhomedir", "--force"]))?;
            let _ = sys.exec(Cmd::new("systemctl").args(["enable", "--now", "oddjobd"]));
            Ok(format!("authselect:{previous}"))
        }
        Family::Suse if sys.have("pam-config") => {
            let _ = sys.exec(Cmd::new("pam-config").args(["-a", "--sss", "--mkhomedir"]));
            Ok("manual".into())
        }
        _ => Ok("manual".into()),
    }
}

/// Brings lgp's PAM lines installed by an earlier version's [`configure`] up to
/// this version (computers joined before the Environment policy have no
/// pam_env line). `how` is what [`configure`] returned. Returns what changed;
/// changes nothing when everything is current or PAM was set up by hand.
pub fn refresh(sys: &Sys, how: &str) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    if how == "debian" {
        // Only a profile join wrote: a missing one was removed on purpose.
        let current = sys.read_string_opt(units::DEBIAN_PAM_PROFILE_PATH)?;
        if current.is_some_and(|t| t != units::DEBIAN_PAM_PROFILE) {
            sys.write_file(units::DEBIAN_PAM_PROFILE_PATH, units::DEBIAN_PAM_PROFILE.as_bytes(), 0o644)?;
            // --package: what Debian maintainer scripts run after changing a profile.
            sys.exec_ok(Cmd::new("pam-auth-update").arg("--package").env("DEBIAN_FRONTEND", "noninteractive"))?;
            changed.push(format!("updated {} and ran pam-auth-update", units::DEBIAN_PAM_PROFILE_PATH));
        }
    } else if how.starts_with("authselect:") {
        let mut edited = false;
        for f in ["system-auth", "password-auth"] {
            let p = format!("{AUTHSELECT_PROFILE_DIR}/{f}");
            let text = sys.read_string_opt(&p)?.unwrap_or_default();
            if let Some(new) = with_lgp_session_lines(&text) {
                sys.write_file(&p, new.as_bytes(), 0o644)?;
                changed.push(format!("added lgp's session lines to {p}"));
                edited = true;
            }
        }
        // The edited profile reaches /etc/pam.d only when it is the selected one.
        let current = sys.query(Cmd::new("authselect").args(["current", "--raw"]))?;
        if edited && current.ok() && current.stdout.split_whitespace().next() == Some("custom/lgp") {
            sys.exec_ok(Cmd::new("authselect").arg("apply-changes"))?;
            changed.push("ran authselect apply-changes".into());
        }
    }
    Ok(changed)
}

/// Undoes [`configure`]. `before` is None for joins recorded by lgp
/// 0.1.0-alpha.1, which did not record it; then only lgp's own hook goes.
pub fn restore(sys: &Sys, how: &str, before: Option<&Before>, warnings: &mut Vec<String>) -> Result<()> {
    if how == "debian" {
        // --disable (not --remove) for profiles whose packages stay installed:
        // a removed profile counts as unseen and is enabled again by the next
        // package upgrade.
        let added: Vec<&str> = match before {
            Some(b) => DEBIAN_PROFILES.iter().map(|p| p.0).filter(|p| !b.pam_profiles.iter().any(|x| x == p)).collect(),
            None => Vec::new(),
        };
        let mut cmd = Cmd::new("pam-auth-update").args(["--remove", "lgp"]);
        if !added.is_empty() {
            cmd = cmd.arg("--disable").args(added);
        }
        let shown = cmd.display();
        let out = sys.exec(cmd.env("DEBIAN_FRONTEND", "noninteractive"))?;
        if !out.ok() {
            warnings.push(format!("`{shown}` failed, so PAM may still use SSSD: {}", out.error_text()));
        }
    } else if let Some(previous) = how.strip_prefix("authselect:") {
        restore_authselect(sys, previous, warnings)?;
    }
    Ok(())
}

/// Selects the profile that was in use before join, or a local-only one
/// when there was none (or it is gone), then deletes lgp's custom profile.
fn restore_authselect(sys: &Sys, previous: &str, warnings: &mut Vec<String>) -> Result<()> {
    let list = sys.query(Cmd::new("authselect").arg("list"))?;
    let listed: Vec<&str> =
        if list.ok() { list.stdout.lines().filter_map(|l| l.trim().trim_start_matches('-').split_whitespace().next()).collect() } else { Vec::new() };
    let mut words: Vec<&str> = previous.split_whitespace().collect();
    if !words.first().is_some_and(|p| *p != "custom/lgp" && listed.contains(p)) {
        // authselect 1.2 (RHEL 9) has no `local` profile; `minimal` is its local-users-only one.
        words = vec![if listed.contains(&"local") { "local" } else { "minimal" }];
    }
    let out = sys.exec(Cmd::new("authselect").arg("select").args(words.iter().copied()).arg("--force"))?;
    if !out.ok() {
        warnings.push(format!(
            "`authselect select {} --force` failed, so PAM and NSS still use SSSD through custom/lgp; select a local profile yourself (see `authselect list`): {}",
            words.join(" "),
            out.error_text()
        ));
        return Ok(());
    }
    if !sys.dry_run {
        match std::fs::remove_dir_all(sys.path(AUTHSELECT_PROFILE_DIR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => warnings.push(format!("cannot remove {AUTHSELECT_PROFILE_DIR}: {e}")),
            _ => {}
        }
    }
    Ok(())
}

/// Takes `sss` out of the nsswitch.conf lines it was not on before join.
/// A symlinked nsswitch.conf belongs to authselect and is left to it.
pub fn restore_nsswitch(sys: &Sys, before: Option<&Before>, warnings: &mut Vec<String>) -> Result<()> {
    let Some(before) = before else { return Ok(()) };
    let path = sys.path("/etc/nsswitch.conf");
    if std::fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
        return Ok(());
    }
    let text = sys.read_string_opt("/etc/nsswitch.conf")?.unwrap_or_default();
    if let Some(new) = nsswitch_without_sss(&text, &before.nsswitch_sss) {
        if let Err(e) = sys.write_file("/etc/nsswitch.conf", new.as_bytes(), 0o644) {
            warnings.push(format!("cannot remove sss from /etc/nsswitch.conf, so domain users may still resolve: {e:#}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing::{self, install};

    fn put(sys: &Sys, p: &str, content: &str) {
        let path = sys.path(p);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn nsswitch_editing() {
        let t = "# comment\npasswd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts: files dns\n";
        let n = nsswitch_with_sss(t).unwrap();
        assert!(n.contains("passwd:         files systemd sss\n"));
        assert!(n.contains("shadow:         files sss\n"));
        assert!(n.contains("hosts: files dns\n"));
        assert_eq!(nsswitch_with_sss(&n), None);

        let t = "# sss here stays\npasswd:   files systemd sss\ngroup:    files sss [NOTFOUND=return] systemd\nsudoers:  sss\nhosts:    files dns\nnetgroup: nis sss\n";
        let n = nsswitch_without_sss(t, &["netgroup".to_owned()]).unwrap();
        assert_eq!(n, "# sss here stays\npasswd:   files systemd\ngroup:    files systemd\nsudoers:  files\nhosts:    files dns\nnetgroup: nis sss\n");
        assert_eq!(nsswitch_without_sss(&n, &["netgroup".to_owned()]), None);
    }

    #[test]
    fn authselect_profile_gets_the_pam_env_and_lgp_session_lines() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "authselect");
        let rocky = Distro::from_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4");
        // What `authselect create-profile lgp -b sssd` leaves (RHEL 9, abridged).
        let system_auth = "auth        required                                     pam_env.so\n\
                           auth        sufficient                                   pam_unix.so {if not \"without-nullok\":nullok}\n\
                           session     optional                                     pam_keyinit.so revoke\n\
                           session     required                                     pam_unix.so\n\
                           session     optional                                     pam_sss.so\n";
        put(&sys, "/etc/authselect/custom/lgp/system-auth", system_auth);
        put(&sys, "/etc/authselect/custom/lgp/password-auth", system_auth);
        assert_eq!(configure(&sys, &rocky).unwrap(), "authselect:");
        assert!(fake.ran("authselect select custom/lgp with-mkhomedir --force"));
        for f in ["system-auth", "password-auth"] {
            let text = std::fs::read_to_string(sys.path(format!("/etc/authselect/custom/lgp/{f}"))).unwrap();
            assert!(text.starts_with(system_auth), "{f}: the profile's own lines changed");
            assert_eq!(&text[system_auth.len()..], format!("{}\n{}\n", units::PAM_ENV_LINE, units::PAM_LINE), "{f}");
            assert!(text.contains("session     optional      pam_env.so readenv=1 envfile=/etc/lgp/environment\n"));
            // Joining again adds nothing.
            assert_eq!(with_lgp_session_lines(&text), None);
        }
        // A profile from an older join that has only the lgp hook gets pam_env too.
        let old = format!("{system_auth}{}\n", units::PAM_LINE);
        assert_eq!(with_lgp_session_lines(&old), Some(format!("{old}{}\n", units::PAM_ENV_LINE)));
        assert_eq!(with_lgp_session_lines(""), None);
    }

    #[test]
    fn refresh_updates_an_older_debian_profile_once() {
        let (_d, sys, fake) = testing::sys();
        // Nothing written by join: nothing to refresh.
        assert!(refresh(&sys, "debian").unwrap().is_empty());
        // The alpha.2 profile: the lgp hook without pam_env.
        let old = "Name: Linux Group Policy (user policy, logon and logoff scripts)\nDefault: yes\nPriority: 0\nSession-Type: Additional\nSession:\n\toptional\t\t\tpam_exec.so quiet /usr/sbin/lgp pam\n";
        put(&sys, units::DEBIAN_PAM_PROFILE_PATH, old);
        let changed = refresh(&sys, "debian").unwrap();
        assert_eq!(changed.len(), 1, "{changed:?}");
        assert_eq!(std::fs::read_to_string(sys.path(units::DEBIAN_PAM_PROFILE_PATH)).unwrap(), units::DEBIAN_PAM_PROFILE);
        assert_eq!(fake.commands(), ["pam-auth-update --package"]);
        // Current: nothing runs again.
        assert!(refresh(&sys, "debian").unwrap().is_empty());
        assert_eq!(fake.commands().len(), 1);
        // Set up by hand: left alone.
        assert!(refresh(&sys, "manual").unwrap().is_empty());
    }

    #[test]
    fn refresh_adds_pam_env_to_an_older_authselect_profile() {
        let (_d, sys, fake) = testing::sys();
        let old = format!("session     required      pam_unix.so\n{}\n", units::PAM_LINE);
        put(&sys, "/etc/authselect/custom/lgp/system-auth", &old);
        put(&sys, "/etc/authselect/custom/lgp/password-auth", &old);
        fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
        let changed = refresh(&sys, "authselect:sssd").unwrap();
        assert_eq!(changed.len(), 3, "{changed:?}");
        for f in ["system-auth", "password-auth"] {
            let text = std::fs::read_to_string(sys.path(format!("/etc/authselect/custom/lgp/{f}"))).unwrap();
            assert_eq!(text, format!("{old}{}\n", units::PAM_ENV_LINE));
        }
        assert!(fake.ran("authselect apply-changes"), "{:?}", fake.commands());
        assert!(refresh(&sys, "authselect:sssd").unwrap().is_empty());
        assert_eq!(fake.commands().iter().filter(|c| c.starts_with("authselect apply-changes")).count(), 1);

        // Another profile is selected (the admin changed it): the files are
        // updated for later, but the selected profile is not touched.
        let (_d, sys, fake) = testing::sys();
        put(&sys, "/etc/authselect/custom/lgp/system-auth", &old);
        fake.respond("authselect current", 0, "sssd\n");
        refresh(&sys, "authselect:").unwrap();
        assert!(!fake.ran("authselect apply-changes"));
    }

    #[test]
    fn records_what_was_there_before_join() {
        let (_d, sys, _fake) = testing::sys();
        put(&sys, "/etc/nsswitch.conf", "passwd: files sss\ngroup: files\n#shadow: files sss\nhosts: files sss\n");
        put(&sys, "/etc/pam.d/common-auth", "auth [success=2 default=ignore] pam_unix.so\nauth [success=1 default=ignore] pam_sss.so use_first_pass\n");
        put(&sys, "/etc/pam.d/common-session", "# session optional pam_mkhomedir.so\n");
        let b = record_before(&sys, Family::Debian).unwrap();
        assert_eq!(b, Before { nsswitch_sss: vec!["passwd".into()], pam_profiles: vec!["sss".into()] });
        assert!(record_before(&sys, Family::RedHat).unwrap().pam_profiles.is_empty());
    }

    #[test]
    fn debian_restore_disables_only_profiles_join_enabled() {
        let (_d, sys, fake) = testing::sys();
        let before = Before { nsswitch_sss: vec![], pam_profiles: vec!["mkhomedir".into()] };
        let mut w = Vec::new();
        restore(&sys, "debian", Some(&before), &mut w).unwrap();
        assert_eq!(fake.commands(), ["pam-auth-update --remove lgp --disable sss"]);

        let before = Before { nsswitch_sss: vec![], pam_profiles: vec!["sss".into(), "mkhomedir".into()] };
        restore(&sys, "debian", Some(&before), &mut w).unwrap();
        restore(&sys, "debian", None, &mut w).unwrap();
        assert_eq!(fake.commands()[1..], ["pam-auth-update --remove lgp", "pam-auth-update --remove lgp"]);
        assert!(w.is_empty());

        fake.respond("pam-auth-update", 1, "boom");
        restore(&sys, "debian", None, &mut w).unwrap();
        assert!(w[0].contains("pam-auth-update --remove lgp") && w[0].contains("boom"), "{w:?}");
    }

    #[test]
    fn authselect_restore_falls_back_to_a_local_profile() {
        let (_d, sys, fake) = testing::sys();
        install(&sys, "authselect");
        put(&sys, "/etc/authselect/custom/lgp/system-auth", "auth sufficient pam_sss.so\n");
        // authselect 1.2 (RHEL 9): no `local` profile.
        fake.respond(
            "authselect list",
            0,
            "- minimal\t Local users only for minimal installations\n- sssd\t Enable SSSD\n- winbind\t Enable winbind\n- custom/lgp\t Enable SSSD\n",
        );
        let mut w = Vec::new();
        restore(&sys, "authselect:", None, &mut w).unwrap();
        assert!(fake.ran("authselect select minimal --force"), "{:?}", fake.commands());
        assert!(w.is_empty(), "{w:?}");
        assert!(!sys.exists(AUTHSELECT_PROFILE_DIR));

        // A previous profile that still exists is restored as it was.
        restore(&sys, "authselect:sssd with-mkhomedir", None, &mut w).unwrap();
        assert!(fake.ran("authselect select sssd with-mkhomedir --force"));
        // authselect 1.3+ has `local`; a profile that is gone falls back to it.
        fake.respond("authselect list", 0, "- local\t Local users only\n- sssd\t Enable SSSD\n");
        restore(&sys, "authselect:nis", None, &mut w).unwrap();
        assert!(fake.ran("authselect select local --force"));
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn failed_authselect_restore_is_a_warning_and_keeps_the_profile() {
        let (_d, sys, fake) = testing::sys();
        put(&sys, "/etc/authselect/custom/lgp/system-auth", "auth sufficient pam_sss.so\n");
        fake.respond("authselect list", 0, "- minimal\t Local users only\n");
        fake.respond("authselect select", 1, "[error] Unable to get profile information");
        let mut w = Vec::new();
        restore(&sys, "authselect:", None, &mut w).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("authselect select minimal --force") && w[0].contains("custom/lgp"), "{w:?}");
        assert!(sys.exists(AUTHSELECT_PROFILE_DIR));
    }

    #[test]
    fn nsswitch_restore_skips_authselect_symlinks_and_old_joins() {
        let (_d, sys, _fake) = testing::sys();
        put(&sys, "/etc/authselect/nsswitch.conf", "passwd: sss files\n");
        std::os::unix::fs::symlink(sys.path("/etc/authselect/nsswitch.conf"), sys.path("/etc/nsswitch.conf")).unwrap();
        let mut w = Vec::new();
        restore_nsswitch(&sys, Some(&Before::default()), &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/authselect/nsswitch.conf")).unwrap(), "passwd: sss files\n");

        std::fs::remove_file(sys.path("/etc/nsswitch.conf")).unwrap();
        put(&sys, "/etc/nsswitch.conf", "passwd: files sss\n");
        restore_nsswitch(&sys, None, &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/nsswitch.conf")).unwrap(), "passwd: files sss\n");
        restore_nsswitch(&sys, Some(&Before::default()), &mut w).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/etc/nsswitch.conf")).unwrap(), "passwd: files\n");
        assert!(w.is_empty());
    }
}
