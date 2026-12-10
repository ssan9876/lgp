//! `lgp pam`: called by pam_exec at session open/close. Applies user policy
//! (mapping the user's drives) and starts logon scripts at open, runs logoff
//! scripts at close and disconnects the drives lgp mapped when the user's last
//! session closes. It must never get in the way of a login: it always exits 0,
//! and when the domain or the refresh lock is slow it falls back to the last
//! cached user policy.

use crate::cse::gpp::drives;
use crate::cse::{scripts, Logon, UserInfo};
use crate::sys::{Cmd, Sys};
use anyhow::Result;
use std::os::unix::process::CommandExt;

/// PAM services that are not a user logon (or are lgp's own `runuser`).
const SKIP_SERVICES: &[&str] = &["sudo", "sudo-i", "su", "su-l", "runuser", "runuser-l", "cron", "crond", "atd", "systemd-user", "polkit-1"];

pub fn lookup_user(sys: &Sys, name: &str) -> Result<Option<UserInfo>> {
    let out = sys.query(Cmd::new("getent").args(["passwd", name]))?;
    if !out.ok() {
        return Ok(None);
    }
    Ok(parse_passwd(out.stdout.lines().next().unwrap_or_default()))
}

pub fn parse_passwd(line: &str) -> Option<UserInfo> {
    let f: Vec<&str> = line.split(':').collect();
    if f.len() < 7 {
        return None;
    }
    Some(UserInfo { name: f[0].to_owned(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()?, home: f[5].to_owned() })
}

/// Local accounts (in /etc/passwd) get no domain user policy.
fn is_local(sys: &Sys, name: &str) -> bool {
    sys.read_string_opt("/etc/passwd").ok().flatten().is_some_and(|t| t.lines().any(|l| l.split(':').next() == Some(name)))
}

pub fn run(sys: &Sys) -> Result<()> {
    let user = std::env::var("PAM_USER").unwrap_or_default();
    let kind = std::env::var("PAM_TYPE").unwrap_or_default();
    let service = std::env::var("PAM_SERVICE").unwrap_or_default();
    if user.is_empty() || user == "root" || SKIP_SERVICES.contains(&service.as_str()) || is_local(sys, &user) {
        return Ok(());
    }
    let Some(info) = lookup_user(sys, &user)? else { return Ok(()) };
    if info.uid < 1000 {
        return Ok(());
    }
    match kind.as_str() {
        "open_session" => {
            let ccache = std::env::var("KRB5CCNAME").ok().filter(|c| !c.is_empty());
            match crate::update_user(sys, &info, Some(Logon { ccache }), 15) {
                Ok(r) => log::info!("user policy for {user}: {} GPO(s)", r.applied.len()),
                Err(e) => log::warn!("user policy for {user} not refreshed: {e:#}"),
            }
            // Logon scripts run in the background (asynchronous, as on Windows 8+),
            // in their own process group so the login can proceed.
            if let Ok(exe) = std::env::current_exe() {
                let _ = std::process::Command::new(exe)
                    .args(["scripts", "logon", "--user", &user])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .process_group(0)
                    .spawn();
            }
        }
        "close_session" => {
            // Logoff scripts first: they may still use the mapped drives.
            let scripts = scripts::run_phase(sys, &scripts::user_dir(&user), "Logoff", Some(&user), 60);
            let session = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.is_empty());
            drives::logoff(sys, &info, session.as_deref());
            scripts?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_lines() {
        let u = parse_passwd("jdoe:*:1668601103:1668600513:John Doe:/home/jdoe:/bin/bash").unwrap();
        assert_eq!((u.uid, u.gid, u.home.as_str()), (1668601103, 1668600513, "/home/jdoe"));
        assert!(parse_passwd("broken").is_none());
    }
}
