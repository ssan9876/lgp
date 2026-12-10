//! Background refresh, honoring the native Windows settings
//! "Set Group Policy refresh interval for computers" (default 90 minutes,
//! random offset up to 30) and "Turn off background refresh of Group Policy".
//!
//! User policy is refreshed in the background too, for each domain user with
//! an open logon session, like Windows does while a user is logged on: every 90
//! minutes plus a random part of 30 per user, counted from the logon (which
//! applied the user's policy) or from the daemon's start. The computer policy
//! "User Group Policy refresh interval" (Linux > Group Policy) changes that, or
//! turns it off; when it is not configured, the Windows "Set Group Policy refresh
//! interval for users" in the user's own GPOs applies. The refresh is `lgp
//! update --user` with the computer's credentials: the user's ticket is not
//! needed to read their groups, OU and GPOs. A user whose refresh fails does
//! not hold up the others.
//!
//! Beside them, the daemon watches logon sessions for the logoff work the PAM
//! close hook cannot do ([`crate::sessions`]).

use crate::cse::UserInfo;
use crate::rsop::{self, NativeSettings};
use crate::source::Principal;
use crate::sys::Sys;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Seconds until the next refresh: interval plus a random part of the offset.
pub fn next_delay(interval_minutes: Option<u32>, offset_minutes: Option<u32>, random: u64) -> u64 {
    // Windows allows 0 (= every 7 seconds); treat it as one minute.
    let interval = u64::from(interval_minutes.unwrap_or(90).clamp(1, 44_640)) * 60;
    let offset = u64::from(offset_minutes.unwrap_or(30).min(1440)) * 60;
    interval + if offset == 0 { 0 } else { random % (offset + 1) }
}

/// Seconds until a user's next background refresh, or `None` when there is
/// none: `machine` is the computer's last RSOP, `user` the user's.
pub fn user_delay(machine: &NativeSettings, user: Option<&NativeSettings>, random: u64) -> Option<u64> {
    if machine.background_refresh_disabled || machine.user_refresh_disabled {
        return None;
    }
    let (interval, offset) = match (machine.user_refresh_minutes, user) {
        (Some(m), _) => (Some(m), machine.user_refresh_offset_minutes),
        (None, Some(u)) => (u.refresh_minutes, u.refresh_offset_minutes),
        (None, None) => (None, None),
    };
    Some(next_delay(interval, offset, random))
}

fn random() -> u64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    // xorshift on time and pid: plenty for spreading load across a fleet.
    let mut x = t.as_nanos() as u64 ^ (u64::from(std::process::id()) << 32);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x
}

pub fn run(sys: &Sys) -> Result<()> {
    log::info!("lgp daemon started");
    match crate::join::refresh_join_files(sys) {
        Ok(changed) => changed.iter().for_each(|c| log::info!("upgraded join setup: {c}")),
        Err(e) => log::warn!("cannot bring the join setup up to this version (run `lgp leave` and `lgp join` if logins lack it): {e:#}"),
    }
    std::thread::scope(|scope| {
        scope.spawn(|| crate::sessions::watch(sys));
        scope.spawn(|| user_refresh_loop(sys));
        refresh_loop(sys)
    })
}

fn refresh_loop(sys: &Sys) -> Result<()> {
    loop {
        let native = rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default();
        let delay = next_delay(native.refresh_minutes, native.refresh_offset_minutes, random());
        log::info!("next policy refresh in {} minutes", delay / 60);
        std::thread::sleep(Duration::from_secs(delay));
        if native.background_refresh_disabled {
            log::info!("background refresh is turned off by policy; skipping");
            continue;
        }
        match crate::update_machine(sys, false) {
            Ok(r) => {
                let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
                log::info!("policy refresh finished: {} GPO(s) applied, {errors} error(s)", r.applied.len());
            }
            Err(e) => log::error!("policy refresh failed: {e:#}"),
        }
    }
}

/// How often the user refresh looks at who is logged on.
const USER_POLL: Duration = Duration::from_secs(60);
/// How long a user refresh waits for the refresh lock (a machine refresh).
const USER_LOCK_WAIT_SECS: u64 = 600;

/// When each logged-on user's next background refresh is due, by uid.
#[derive(Debug, Default)]
pub struct UserSchedule {
    due: BTreeMap<u32, Instant>,
}

impl UserSchedule {
    /// Forgets the users who have no session left, schedules the ones seen for
    /// the first time `delay` from `now` (their logon has just applied their
    /// policy; `None`: no background refresh for them, asked again next time),
    /// and returns the users that are due, longest overdue first.
    pub fn tick(&mut self, now: Instant, present: &BTreeSet<u32>, mut delay: impl FnMut(u32) -> Option<Duration>) -> Vec<u32> {
        self.due.retain(|uid, _| present.contains(uid));
        for uid in present {
            if !self.due.contains_key(uid) {
                if let Some(d) = delay(*uid) {
                    self.due.insert(*uid, now + d);
                }
            }
        }
        let mut due: Vec<(Instant, u32)> = self.due.iter().filter(|(_, t)| **t <= now).map(|(u, t)| (*t, *u)).collect();
        due.sort();
        due.into_iter().map(|(_, u)| u).collect()
    }

    /// After a user's refresh (or a skipped one): the next one `delay` from `now`.
    pub fn done(&mut self, uid: u32, now: Instant, delay: Option<Duration>) {
        match delay {
            Some(d) => {
                self.due.insert(uid, now + d);
            }
            None => {
                self.due.remove(&uid);
            }
        }
    }

    #[cfg(test)]
    pub fn next(&self, uid: u32) -> Option<Instant> {
        self.due.get(&uid).copied()
    }
}

/// The delay before `user`'s next background refresh (none for a uid that is
/// not a domain user).
fn delay_for(sys: &Sys, machine: &NativeSettings, user: Option<&UserInfo>) -> Option<Duration> {
    let user = user?;
    let key = rsop::key_for(&Principal::User { name: user.name.clone(), ccache: None });
    let own = rsop::load(sys, &key).ok().flatten().map(|r| r.native);
    user_delay(machine, own.as_ref(), random()).map(Duration::from_secs)
}

/// The background refresh of user policy (see the module).
fn user_refresh_loop(sys: &Sys) {
    let mut schedule = UserSchedule::default();
    // uid -> the domain user, `None` for a local account; looked up when first
    // seen and before each refresh.
    let mut users: BTreeMap<u32, Option<UserInfo>> = BTreeMap::new();
    loop {
        std::thread::sleep(USER_POLL);
        user_tick(sys, &mut schedule, &mut users, &mut |user| {
            let r = crate::update_user(sys, user, None, USER_LOCK_WAIT_SECS)?;
            let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
            log::info!("user policy refresh for {}: {} GPO(s) applied, {errors} error(s)", user.name, r.applied.len());
            Ok(())
        });
    }
}

/// One look at who is logged on: refreshes the users that are due with
/// `refresh`. A failure is logged, and the next user's turn comes all the same.
pub fn user_tick(sys: &Sys, schedule: &mut UserSchedule, users: &mut BTreeMap<u32, Option<UserInfo>>, refresh: &mut dyn FnMut(&UserInfo) -> Result<()>) {
    let present = match crate::sessions::logged_on_uids(sys) {
        Ok(p) => p,
        Err(e) => {
            log::debug!("cannot read logind's sessions ({e}); no background refresh of user policy now");
            return;
        }
    };
    users.retain(|uid, _| present.contains(uid));
    let machine = rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default();
    let due = schedule.tick(Instant::now(), &present, |uid| {
        let user = users.entry(uid).or_insert_with(|| crate::pam::domain_user(sys, uid));
        let delay = delay_for(sys, &machine, user.as_ref());
        if let (Some(u), Some(d)) = (user.as_ref(), delay) {
            log::info!("{} is logged on: next background refresh of their policy in {} minutes", u.name, d.as_secs() / 60);
        }
        delay
    });
    for uid in due {
        // Looked up again: the name may have changed, the account may be gone.
        let user = crate::pam::domain_user(sys, uid);
        users.insert(uid, user.clone());
        if let Some(u) = &user {
            if delay_for(sys, &machine, Some(u)).is_some() {
                if let Err(e) = refresh(u) {
                    log::warn!("user policy for {} not refreshed: {e:#}", u.name);
                }
            }
        }
        // The user's own RSOP may have changed the interval.
        let machine = rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default();
        schedule.done(uid, Instant::now(), delay_for(sys, &machine, user.as_ref()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing;

    #[test]
    fn delays() {
        assert_eq!(next_delay(None, Some(0), 12345), 90 * 60);
        let d = next_delay(None, None, 7);
        assert!((90 * 60..=120 * 60).contains(&d));
        assert_eq!(next_delay(Some(0), Some(0), 1), 60);
        assert_eq!(next_delay(Some(30), Some(10), 601), 30 * 60);
    }

    #[test]
    fn user_delays() {
        let none = NativeSettings::default();
        // Default: 90 minutes plus up to 30.
        for r in [0, 1, 1799, 1800, 1801, u64::MAX] {
            let d = user_delay(&none, None, r).unwrap();
            assert!((90 * 60..=120 * 60).contains(&d), "{d}");
        }
        assert_eq!(user_delay(&none, None, 0), Some(90 * 60));
        assert_eq!(user_delay(&none, None, 1800), Some(120 * 60));
        // The Windows user setting from the user's GPOs.
        let windows = NativeSettings { refresh_minutes: Some(20), refresh_offset_minutes: Some(0), ..Default::default() };
        assert_eq!(user_delay(&none, Some(&windows), 99), Some(20 * 60));
        // lgp's computer setting wins over it.
        let linux = NativeSettings { user_refresh_minutes: Some(45), user_refresh_offset_minutes: Some(5), ..Default::default() };
        assert_eq!(user_delay(&linux, Some(&windows), 300), Some(50 * 60));
        assert_eq!(user_delay(&linux, Some(&windows), 301), Some(45 * 60));
        // Off: the Linux policy disabled, or background refresh turned off.
        assert_eq!(user_delay(&NativeSettings { user_refresh_disabled: true, ..Default::default() }, Some(&windows), 1), None);
        assert_eq!(user_delay(&NativeSettings { background_refresh_disabled: true, ..linux }, None, 1), None);
    }

    #[test]
    fn schedule_follows_who_is_logged_on() {
        let mut s = UserSchedule::default();
        let t0 = Instant::now();
        let min = Duration::from_secs(60);
        let set = |v: &[u32]| v.iter().copied().collect::<BTreeSet<u32>>();
        // First seen: scheduled, not refreshed (the logon just did it); 2000 is no domain user.
        let delay = |uid: u32| (uid != 2000).then_some(90 * min);
        assert!(s.tick(t0, &set(&[1500, 1600, 2000]), delay).is_empty());
        assert_eq!(s.next(1500), Some(t0 + 90 * min));
        assert_eq!(s.next(2000), None);
        assert!(s.tick(t0 + 89 * min, &set(&[1500, 1600]), delay).is_empty());
        // 1600 logs off before it is due: forgotten; back later, a new 90 minutes.
        assert_eq!(s.tick(t0 + 91 * min, &set(&[1500]), delay), vec![1500]);
        s.done(1500, t0 + 91 * min, Some(95 * min));
        assert!(s.tick(t0 + 100 * min, &set(&[1500, 1600]), delay).is_empty());
        assert_eq!(s.next(1600), Some(t0 + 190 * min));
        // Both due: longest overdue first.
        assert_eq!(s.tick(t0 + 200 * min, &set(&[1500, 1600]), delay), vec![1500, 1600]);
        // Refresh turned off: no longer scheduled until it is on again.
        s.done(1500, t0 + 200 * min, None);
        assert_eq!(s.tick(t0 + 201 * min, &set(&[1500]), |_| None), Vec::<u32>::new());
        assert_eq!(s.next(1500), None);
        s.tick(t0 + 202 * min, &set(&[1500]), delay);
        assert_eq!(s.next(1500), Some(t0 + 292 * min));
    }

    fn logind(sys: &Sys, id: &str, uid: u32, class: &str, state: &str) {
        sys.write_file(format!("/run/systemd/sessions/{id}"), format!("UID={uid}\nUSER=u{uid}\nSTATE={state}\nCLASS={class}\n").as_bytes(), 0o644).unwrap();
    }

    /// Domain users with an open session are refreshed when due; local
    /// accounts, closing and background sessions are not; one user's failure
    /// does not stop the next.
    #[test]
    fn only_logged_on_domain_users_are_refreshed() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file("/etc/passwd", b"admin:x:1000:1000::/home/admin:/bin/bash\n", 0o644).unwrap();
        for (uid, name) in [(1000, "admin"), (1500, "jdoe"), (1600, "asmith"), (1700, "bob"), (1800, "carol")] {
            fake.respond(&format!("getent -s sss passwd {uid}"), 0, &format!("{name}:*:{uid}:{uid}::/home/{name}:/bin/bash\n"));
        }
        logind(&sys, "1", 1000, "user", "active");
        logind(&sys, "2", 1500, "user", "online");
        logind(&sys, "3", 1600, "user", "active");
        logind(&sys, "4", 1700, "user", "closing");
        logind(&sys, "c5", 1800, "background", "active");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        let mut refreshed: Vec<String> = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert!(refreshed.is_empty(), "the logon refreshed them");
        assert_eq!(s.due.keys().copied().collect::<Vec<_>>(), vec![1500, 1600]);
        // Due now (as after 90 minutes); jdoe's refresh fails.
        let past = Instant::now() - Duration::from_secs(1);
        s.due.values_mut().for_each(|t| *t = past);
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            match u.name.as_str() {
                "jdoe" => anyhow::bail!("domain controller unreachable"),
                _ => Ok(()),
            }
        });
        assert_eq!(refreshed, ["jdoe", "asmith"]);
        for uid in [1500, 1600] {
            assert!(s.next(uid).unwrap() > Instant::now() + Duration::from_secs(89 * 60), "{uid} not rescheduled");
        }
        // Logged off: forgotten.
        std::fs::remove_file(sys.path("/run/systemd/sessions/3")).unwrap();
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert_eq!(s.due.keys().copied().collect::<Vec<_>>(), vec![1500]);
        assert!(!users.contains_key(&1600));
    }
}
