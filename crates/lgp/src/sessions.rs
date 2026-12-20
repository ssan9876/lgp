//! Logon sessions, for what lgp does when a user logs off: logoff scripts, and
//! disconnecting the drives it mapped once the user has no session left.
//!
//! **Recording.** At session open the PAM hook records the domain user's logind
//! session in `/run/lgp/sessions/<id>`, after checking that logind
//! (`/run/systemd/sessions/<id>`) knows that id as a session of that user: the
//! id comes from `XDG_SESSION_ID` in the PAM environment, which a user can
//! influence.
//!
//! **Claiming.** The logoff work of a recorded session is done by whoever claims
//! its record first; the claim is a rename to `<id>.closing`, which exactly one
//! process wins, so the work never runs twice.
//!
//! - The close hook claims it and runs the logoff scripts inside the session,
//!   as on Windows.
//! - Where the close hook cannot read lgp's files (RHEL with SELinux enforcing:
//!   the login program runs the close hook in its own domain, `sshd_t` for ssh,
//!   `local_login_t` at the console, `xdm_t` for GDM, which may not read
//!   `/run/lgp` or lgp's state folder), it exits quietly. The lgp daemon watches the
//!   recorded sessions, and once logind has ended one (its record is gone, or
//!   it is closing) and the close hook has not claimed it within a few
//!   seconds, claims it and runs the logoff scripts right after the session.
//!
//! **Drives** mapped in a recorded session are disconnected when the user has no
//! session left: no lgp record of theirs (open, or still closing), and no open
//! logind session of class user. When logind's records cannot be read the
//! drives stay. Both the close hook and the daemon decide under the refresh
//! lock, which a logon holds while it maps drives (its session is recorded
//! before), so a logon at the same moment is never undone.

use crate::cse::{scripts, UserInfo};
use crate::sys::Sys;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{Duration, Instant, SystemTime};

/// lgp's records of open sessions.
pub const SESSIONS_DIR: &str = "/run/lgp/sessions";
/// logind's records of sessions.
pub const LOGIND_DIR: &str = "/run/systemd/sessions";
const CLOSING: &str = ".closing";
/// A claimed record this old is abandoned: whoever claimed it died.
const ABANDONED: Duration = Duration::from_secs(3600);
/// How long the daemon leaves an ended session to the close hook.
pub const GRACE: Duration = Duration::from_secs(10);
/// How often the daemon looks at the sessions.
pub const POLL: Duration = Duration::from_secs(3);

/// A recorded session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

impl Session {
    fn from(u: &UserInfo) -> Self {
        Session { user: u.name.clone(), uid: u.uid, gid: u.gid, home: u.home.clone() }
    }
}

/// A logind session id: letters and digits (`3`, `c12`).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// What logind writes about a session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Logind {
    pub uid: Option<u32>,
    pub state: String,
    pub class: String,
}

impl Logind {
    pub fn parse(text: &str) -> Self {
        let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").trim().to_owned();
        Logind { uid: get("UID").parse().ok(), state: get("STATE"), class: get("CLASS") }
    }

    /// Over: logged off, possibly with processes left behind.
    fn closing(&self) -> bool {
        self.state == "closing"
    }

    /// An open session of a person (not the user manager's, not a background one).
    fn open_user_session(&self) -> bool {
        self.class.starts_with("user") && !self.closing()
    }
}

/// logind's record of session `id`; `Ok(None)` when it has none (the session is
/// over). An error when logind's records cannot be read at all.
pub fn logind(sys: &Sys, id: &str) -> io::Result<Option<Logind>> {
    match std::fs::read_to_string(sys.path(format!("{LOGIND_DIR}/{id}"))) {
        Ok(t) => Ok(Some(Logind::parse(&t))),
        Err(e) if e.kind() == io::ErrorKind::NotFound && sys.path(LOGIND_DIR).is_dir() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Every session logind has.
fn logind_all(sys: &Sys) -> io::Result<Vec<(String, Logind)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(sys.path(LOGIND_DIR))? {
        let e = e?;
        let id = e.file_name().to_string_lossy().into_owned();
        if !valid_id(&id) {
            continue;
        }
        match std::fs::read_to_string(e.path()) {
            Ok(t) => v.push((id, Logind::parse(&t))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(v)
}

/// The uids with an open logind session of a person (class `user`, not
/// closing): who is logged on, for the background refresh of user policy.
pub fn logged_on_uids(sys: &Sys) -> io::Result<BTreeSet<u32>> {
    Ok(logind_all(sys)?.into_iter().filter(|(_, s)| s.open_user_session()).filter_map(|(_, s)| s.uid).collect())
}

fn record_path(id: &str) -> String {
    format!("{SESSIONS_DIR}/{id}")
}

fn closing_path(id: &str) -> String {
    format!("{SESSIONS_DIR}/{id}{CLOSING}")
}

/// At session open: records `id` if logind knows it as a session of `user`.
/// Returns the id it recorded.
pub fn open(sys: &Sys, user: &UserInfo, id: Option<&str>) -> Option<String> {
    let Some(id) = id.filter(|i| valid_id(i)) else {
        log::info!("{}: the logon has no logind session; drives it maps stay connected until reboot", user.name);
        return None;
    };
    match logind(sys, id) {
        Ok(Some(s)) if s.uid == Some(user.uid) => {}
        Ok(_) => {
            log::warn!("{}: XDG_SESSION_ID {id} is not a logind session of this user; the session is not recorded", user.name);
            return None;
        }
        Err(e) => {
            log::info!("{}: cannot read logind's session {id} ({e}); the session is not recorded", user.name);
            return None;
        }
    }
    let json = serde_json::to_vec(&Session::from(user)).expect("serializable");
    match sys.write_file(record_path(id), &json, 0o600) {
        Ok(()) => Some(id.to_owned()),
        Err(e) => {
            log::warn!("{}: cannot record session {id}: {e:#}", user.name);
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// This process does the logoff work of the session.
    Claimed(Session),
    /// Another process claimed it.
    Taken,
    /// lgp did not record the session (or not for this user).
    NotRecorded,
}

/// Claims the logoff work of session `id` (for `user`, when given). An error
/// (`PermissionDenied` under SELinux in the close hook) claims nothing.
pub fn claim(sys: &Sys, id: &str, user: Option<&str>) -> io::Result<Claim> {
    if !valid_id(id) {
        return Ok(Claim::NotRecorded);
    }
    let (path, closing) = (sys.path(record_path(id)), sys.path(closing_path(id)));
    let session: Session = match std::fs::read(&path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return match std::fs::symlink_metadata(&closing) {
                Ok(_) => Ok(Claim::Taken),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Claim::NotRecorded),
                Err(e) => Err(e),
            };
        }
        Err(e) => return Err(e),
    };
    if user.is_some_and(|u| u != session.user) {
        return Ok(Claim::NotRecorded);
    }
    match std::fs::rename(&path, &closing) {
        Ok(()) => Ok(Claim::Claimed(session)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Claim::Taken),
        Err(e) => Err(e),
    }
}

/// A record in [`SESSIONS_DIR`].
struct Entry {
    id: String,
    session: Session,
    claimed: bool,
    age: Duration,
}

fn entries(sys: &Sys) -> io::Result<Vec<Entry>> {
    let dir = match std::fs::read_dir(sys.path(SESSIONS_DIR)) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut v = Vec::new();
    for e in dir {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let (id, claimed) = match name.strip_suffix(CLOSING) {
            Some(id) => (id.to_owned(), true),
            None => (name.clone(), false),
        };
        if !valid_id(&id) {
            continue;
        }
        let Ok(bytes) = std::fs::read(e.path()) else { continue };
        let Ok(session) = serde_json::from_slice::<Session>(&bytes) else { continue };
        let age = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok()).unwrap_or_default();
        v.push(Entry { id, session, claimed, age });
    }
    v.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(v)
}

/// Whether `user` has no session left: no lgp record of theirs (open or closing,
/// but not abandoned) and no open logind user session, `except` the one
/// closing. An error when that cannot be known.
pub fn no_session_left(sys: &Sys, user: &str, uid: u32, except: Option<&str>) -> io::Result<bool> {
    let ours = entries(sys)?.into_iter().any(|e| e.session.user == user && Some(e.id.as_str()) != except && !(e.claimed && e.age > ABANDONED));
    if ours {
        return Ok(false);
    }
    Ok(!logind_all(sys)?.iter().any(|(id, s)| s.uid == Some(uid) && s.open_user_session() && Some(id.as_str()) != except))
}

/// Disconnects the drives `user` mapped in their sessions if they have no
/// session left. Decided under the refresh lock, waited for at most `wait`;
/// when it is busy the daemon tries again later.
pub fn sweep(sys: &Sys, user: &str, uid: u32, except: Option<&str>, wait: Duration) -> Result<usize> {
    let left = |sys: &Sys| match no_session_left(sys, user, uid, except) {
        Ok(v) => v,
        Err(e) => {
            log::debug!("{user}: cannot tell whether a session is left ({e}); mapped drives stay connected");
            false
        }
    };
    if !left(sys) {
        return Ok(0);
    }
    let _lock = match crate::engine::lock_within(sys, Some(wait)) {
        Ok(l) => l,
        Err(e) => {
            log::info!("{user}: mapped drives are disconnected later: {e:#}");
            return Ok(0);
        }
    };
    if !left(sys) {
        return Ok(0);
    }
    Ok(crate::cse::gpp::drives::disconnect_session_drives(sys, user))
}

/// The logoff work of a claimed session: logoff scripts, then the drives if no
/// session is left.
pub fn logoff(sys: &Sys, id: &str, s: &Session, wait: Duration) {
    if let Err(e) = scripts::run_phase(sys, &crate::state_paths::user_scripts(&s.user), "Logoff", Some(&s.user), 60) {
        log::warn!("{}: logoff scripts: {e:#}", s.user);
    }
    if let Err(e) = sys.remove_file(closing_path(id)) {
        log::warn!("{}: {e:#}", s.user);
    }
    if let Err(e) = sweep(sys, &s.user, s.uid, Some(id), wait) {
        log::warn!("{}: {e:#}", s.user);
    }
}

/// The close hook (PAM close_session) for `user`'s session `id`.
pub fn close(sys: &Sys, user: &UserInfo, id: Option<&str>) -> Result<()> {
    let claim = match id {
        Some(id) => claim(sys, id, Some(&user.name)),
        None => Ok(Claim::NotRecorded),
    };
    match claim {
        Ok(Claim::Claimed(s)) => logoff(sys, id.unwrap_or_default(), &s, Duration::from_secs(10)),
        Ok(Claim::Taken) => log::debug!("{}: the lgp daemon does the logoff work of session {}", user.name, id.unwrap_or_default()),
        Ok(Claim::NotRecorded) => {
            // A session lgp did not record (no logind): its logoff scripts run here;
            // drives it mapped stay until reboot.
            if let Err(e) = scripts::run_phase(sys, &crate::state_paths::user_scripts(&user.name), "Logoff", Some(&user.name), 60) {
                if denied(&e) {
                    log::debug!("{}: cannot read the logoff scripts here: {e:#}", user.name);
                } else {
                    return Err(e);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // SELinux (sshd_t): the daemon does it once logind has ended the session.
            log::debug!("{}: cannot read {SESSIONS_DIR} ({e}); the lgp daemon does the logoff work when the session ends", user.name);
        }
        Err(e) => log::warn!("{}: cannot claim session {}: {e}; the lgp daemon does the logoff work when the session ends", user.name, id.unwrap_or_default()),
    }
    Ok(())
}

fn denied(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<io::Error>().is_some_and(|io| io.kind() == io::ErrorKind::PermissionDenied))
}

/// One look at the sessions, by the daemon. `ended` remembers when it first saw
/// each recorded session over, so the close hook gets `grace` to claim it.
pub fn tick(sys: &Sys, ended: &mut BTreeMap<String, Instant>, grace: Duration) {
    let list = match entries(sys) {
        Ok(l) => l,
        Err(e) => {
            log::warn!("cannot read {SESSIONS_DIR}: {e}");
            return;
        }
    };
    let mut over = BTreeSet::new();
    let mut claimed = Vec::new();
    for e in list {
        if e.claimed {
            if e.age > ABANDONED {
                log::warn!("{}: the logoff of session {} was abandoned; dropping its record", e.session.user, e.id);
                let _ = sys.remove_file(closing_path(&e.id));
            }
            continue;
        }
        match logind(sys, &e.id) {
            Ok(Some(s)) if !s.closing() => continue,
            Ok(_) => {}
            Err(err) => {
                log::debug!("cannot read logind's session {}: {err}", e.id);
                continue;
            }
        }
        over.insert(e.id.clone());
        let first = *ended.entry(e.id.clone()).or_insert_with(Instant::now);
        if first.elapsed() < grace {
            continue;
        }
        match claim(sys, &e.id, None) {
            Ok(Claim::Claimed(s)) => {
                log::info!("{}: session {} ended; running its logoff work", s.user, e.id);
                claimed.push((e.id, s));
            }
            Ok(_) => {}
            Err(err) => log::warn!("cannot claim session {}: {err}", e.id),
        }
    }
    ended.retain(|id, _| over.contains(id));
    // Logoff scripts of several sessions run side by side.
    std::thread::scope(|scope| {
        for (id, s) in &claimed {
            scope.spawn(move || logoff(sys, id, s, Duration::ZERO));
        }
    });
    // Drives whose disconnection did not happen yet (the lock was busy, a
    // session ended without lgp seeing it close).
    for (user, uid) in crate::cse::gpp::drives::session_users(sys) {
        if let Err(e) = sweep(sys, &user, uid, None, Duration::ZERO) {
            log::warn!("{user}: {e:#}");
        }
    }
}

/// The daemon's session watch: [`tick`] every [`POLL`].
pub fn watch(sys: &Sys) {
    let mut ended = BTreeMap::new();
    loop {
        tick(sys, &mut ended, GRACE);
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests;
