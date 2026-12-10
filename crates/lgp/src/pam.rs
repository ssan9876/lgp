//! `lgp pam`: called by pam_exec at session open/close. Applies user policy
//! (mapping the user's drives) and starts logon scripts at open, runs logoff
//! scripts at close and disconnects the drives lgp mapped when the user's last
//! session closes ([`crate::sessions`]; where the close hook may not read lgp's
//! files, under SELinux, the lgp daemon does that right after the session).
//! It must never get in the way of a login: it always exits 0, and when the
//! domain or the refresh lock is slow it falls back to the last cached user
//! policy.

use crate::cse::{Logon, UserInfo};
use crate::sessions;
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

/// `XDG_SESSION_ID` (pam_systemd), when it is a logind session id.
fn session_id() -> Option<String> {
    std::env::var("XDG_SESSION_ID").ok().filter(|s| sessions::valid_id(s))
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
            // Recorded before the refresh maps drives: see `sessions` on the lock.
            let session = sessions::open(sys, &info, session_id().as_deref());
            match crate::update_user(sys, &info, Some(Logon { ccache, session }), 15) {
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
        "close_session" => sessions::close(sys, &info, session_id().as_deref())?,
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
