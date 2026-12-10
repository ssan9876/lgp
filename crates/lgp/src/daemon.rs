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
//! The change watch stands in for GPMC's "Group Policy Update...", which Linux
//! computers do not answer: every few minutes (Linux > Group Policy > "Refresh
//! when Group Policy changes", 5 when not configured) it reads, with the
//! computer's credentials, the SOM chain and linked GPOs of the computer and of
//! each logged-on domain user, and compares their fingerprint with the one the
//! principal's last refresh saved ([`watch_due`]). When they differ, that
//! principal is refreshed after a random wait of up to two minutes
//! ([`watch_jitter`]), so that an edited GPO does not send a whole OU to the
//! domain controller in the same second; a user's refresh is made due, and runs
//! in the user refresh like any other (it yields to logons). A poll that fails
//! triggers nothing.
//!
//! Beside them, the daemon watches logon sessions for the logoff work the PAM
//! close hook cannot do ([`crate::sessions`]).

use crate::cse::UserInfo;
use crate::rsop::{self, NativeSettings};
use crate::source::{PolicySource, Principal};
use crate::sys::Sys;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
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

/// The change watch's rule: the principal is refreshed when the directory's
/// fingerprint is not the one its last refresh saved (or none was saved).
pub fn watch_due(saved: Option<&str>, polled: &str) -> bool {
    saved != Some(polled)
}

/// The longest random wait before a refresh the change watch starts.
pub const WATCH_JITTER_MAX: Duration = Duration::from_secs(120);

/// The random wait before a refresh the change watch starts: 0 to 120 seconds.
pub fn watch_jitter(random: u64) -> Duration {
    Duration::from_secs(random % (WATCH_JITTER_MAX.as_secs() + 1))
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
    let watched = Mutex::new(Watched::default());
    std::thread::scope(|scope| {
        scope.spawn(|| supervise("the session watch", RESTART_PAUSE, None, || crate::sessions::watch(sys)));
        scope.spawn(|| supervise("the background refresh of user policy", RESTART_PAUSE, None, || user_refresh_loop(sys, &watched)));
        scope.spawn(|| supervise("the change watch", RESTART_PAUSE, None, || watch_loop(sys, &watched)));
        refresh_loop(sys)
    })
}

/// How long a thread that stopped waits before it starts again.
const RESTART_PAUSE: Duration = Duration::from_secs(60);

/// Runs `work` (a loop that should never end) again after `pause` whenever it
/// panics or returns, so that a bug in one part does not stop the daemon's
/// others; `runs` limits the runs (tests). Returns how many runs there were.
fn supervise(what: &str, pause: Duration, runs: Option<usize>, mut work: impl FnMut()) -> usize {
    let mut n = 0;
    loop {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut work)) {
            Ok(()) => log::error!("{what} stopped; starting it again in {} seconds", pause.as_secs()),
            Err(p) => log::error!("{what} failed ({}); starting it again in {} seconds", panic_text(&*p), pause.as_secs()),
        }
        n += 1;
        if runs.is_some_and(|max| n >= max) {
            return n;
        }
        std::thread::sleep(pause);
    }
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "panic".into())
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
        refresh_machine(sys);
    }
}

fn refresh_machine(sys: &Sys) {
    match crate::update_machine(sys, false) {
        Ok(r) => {
            let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
            log::info!("policy refresh finished: {} GPO(s) applied, {errors} error(s)", r.applied.len());
        }
        Err(e) => log::error!("policy refresh failed: {e:#}"),
    }
}

fn machine_native(sys: &Sys) -> NativeSettings {
    rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default()
}

/// What the change watch and the background refresh of user policy share.
#[derive(Debug, Default)]
pub struct Watched {
    /// The logged-on domain users whose policy is refreshed in the background: uid -> name.
    users: BTreeMap<u32, String>,
    /// Users whose GPOs changed in the directory: uid -> when their refresh is due.
    due: BTreeMap<u32, Instant>,
}

/// The data, also after a thread panicked holding the lock (it is only maps).
fn watched(shared: &Mutex<Watched>) -> MutexGuard<'_, Watched> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one poll of the change watch found changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changed {
    pub machine: bool,
    pub users: Vec<u32>,
}

/// Compares each principal's fingerprint in `src` with the one its last refresh
/// saved. A principal whose poll fails is left alone until the next one.
pub fn poll(sys: &Sys, src: &dyn PolicySource, users: &BTreeMap<u32, String>) -> Changed {
    let machine = rsop::load(sys, "machine").ok().flatten();
    let mut changed = Changed::default();
    let polled_machine = match src.fingerprint(&Principal::Machine) {
        Ok(fp) => {
            changed.machine = watch_due(machine.as_ref().and_then(|r| r.watch_fingerprint.as_deref()), &fp);
            Some(fp)
        }
        Err(e) => {
            log::debug!("change watch: cannot read the computer's GPOs ({e:#}); trying again at the next check");
            None
        }
    };
    // Under loopback the user's GPOs come from the computer's chain too.
    let loopback = machine.as_ref().is_some_and(|r| r.native.loopback_mode.is_some());
    for (uid, name) in users {
        let principal = Principal::User { name: name.clone(), ccache: None };
        let polled = match (src.fingerprint(&principal), &polled_machine) {
            (Ok(fp), _) if !loopback => fp,
            (Ok(fp), Some(m)) => crate::source::with_loopback(&fp, m),
            (Ok(_), None) => continue,
            (Err(e), _) => {
                log::debug!("change watch: cannot read {name}'s GPOs ({e:#}); trying again at the next check");
                continue;
            }
        };
        let saved = rsop::load(sys, &rsop::key_for(&principal)).ok().flatten().and_then(|r| r.watch_fingerprint);
        if watch_due(saved.as_deref(), &polled) {
            changed.users.push(*uid);
        }
    }
    changed
}

/// How long the change watch waits before it looks whether it was turned on.
const WATCH_OFF_RECHECK: Duration = Duration::from_secs(5 * 60);

/// The change watch (see the module).
fn watch_loop(sys: &Sys, shared: &Mutex<Watched>) {
    let mut last = None;
    loop {
        let minutes = machine_native(sys).change_watch();
        if minutes != last {
            match minutes {
                Some(m) => log::info!("change watch: checking the domain for changed Group Policy every {m} minute(s)"),
                None => log::info!("change watch: off by policy"),
            }
            last = minutes;
        }
        std::thread::sleep(minutes.map_or(WATCH_OFF_RECHECK, |m| Duration::from_secs(u64::from(m) * 60)));
        watch_tick(sys, shared, &mut |users| poll_domain(sys, users), &mut std::thread::sleep, &mut || refresh_machine(sys));
    }
}

/// [`poll`] on the domain, with the computer's credentials (read only).
fn poll_domain(sys: &Sys, users: &BTreeMap<u32, String>) -> Result<Changed> {
    let cfg = crate::config::Config::require(sys)?;
    let src = crate::ad::AdSource::connect(sys, &cfg, false)?;
    Ok(poll(sys, &src, users))
}

/// One check of the change watch, unless it is off (then nothing is read):
/// `poll_with` connects and runs [`poll`] for the users; the users whose GPOs
/// changed are made due after a random wait, and the computer, if it changed,
/// is refreshed with `refresh` after one (`wait`).
pub fn watch_tick(
    sys: &Sys,
    shared: &Mutex<Watched>,
    poll_with: &mut dyn FnMut(&BTreeMap<u32, String>) -> Result<Changed>,
    wait: &mut dyn FnMut(Duration),
    refresh: &mut dyn FnMut(),
) {
    let native = machine_native(sys);
    if native.change_watch().is_none() {
        return;
    }
    // Users only while their policy is refreshed in the background.
    let users = if user_delay(&native, None, 0).is_some() { watched(shared).users.clone() } else { BTreeMap::new() };
    let changed = match poll_with(&users) {
        Ok(c) => c,
        Err(e) => {
            log::debug!("change watch: cannot reach the domain ({e:#}); trying again at the next check");
            return;
        }
    };
    let now = Instant::now();
    for uid in changed.users {
        let jitter = watch_jitter(random());
        let name = users.get(&uid).map_or("a user", String::as_str);
        log::info!("change watch: Group Policy for {name} changed in the domain; refreshing it in {} seconds", jitter.as_secs());
        watched(shared).due.insert(uid, now + jitter);
    }
    if changed.machine {
        let jitter = watch_jitter(random());
        log::info!("change watch: Group Policy for this computer changed in the domain; refreshing it in {} seconds", jitter.as_secs());
        wait(jitter);
        refresh();
    }
}

/// How often the user refresh looks at who is logged on.
const USER_POLL: Duration = Duration::from_secs(60);
/// How long a user refresh waits for the refresh lock (a machine refresh).
const USER_LOCK_WAIT_SECS: u64 = 600;
/// A refresh that gave way to a logon is due again after this.
const YIELD_RETRY: Duration = Duration::from_secs(120);
/// A uid that is no domain user, or could not be looked up, is looked up again
/// after this, doubled each time up to [`LOOKUP_RETRY_MAX`].
const LOOKUP_RETRY: Duration = Duration::from_secs(5 * 60);
const LOOKUP_RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// What the refresh knows of a logged-on uid.
#[derive(Debug, Default)]
pub struct Known {
    /// The domain user; `None` when the uid is not one (or the lookup failed).
    user: Option<UserInfo>,
    /// When to look a uid that is not (yet) a domain user up again.
    retry: Option<Instant>,
    backoff: Duration,
    looked_up: bool,
}

impl Known {
    fn needs_lookup(&self, now: Instant) -> bool {
        !self.looked_up || self.retry.is_some_and(|t| t <= now)
    }

    fn record(&mut self, uid: u32, found: Result<Option<UserInfo>>, now: Instant) {
        self.looked_up = true;
        match found {
            Ok(Some(u)) => {
                *self = Known { user: Some(u), looked_up: true, ..Default::default() };
                return;
            }
            Ok(None) => {}
            Err(e) => log::warn!("cannot tell whether uid {uid} is a domain user ({e:#}); asking again later"),
        }
        self.user = None;
        self.backoff = (self.backoff * 2).clamp(LOOKUP_RETRY, LOOKUP_RETRY_MAX);
        self.retry = Some(now + self.backoff);
    }
}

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

    /// Makes a scheduled user's refresh due at `at` if that is sooner (the
    /// change watch saw their GPOs change).
    pub fn bring_forward(&mut self, uid: u32, at: Instant) {
        if let Some(t) = self.due.get_mut(&uid) {
            *t = (*t).min(at);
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

/// Between the change watch and the user refresh: the users the watch saw
/// change are brought forward in `schedule`, and the watch gets the users
/// `schedule` refreshes in the background (the others it does not poll).
pub fn share_with_watch(shared: &Mutex<Watched>, schedule: &mut UserSchedule, users: &BTreeMap<u32, Known>) {
    let mut w = watched(shared);
    for (uid, at) in std::mem::take(&mut w.due) {
        schedule.bring_forward(uid, at);
    }
    w.users = schedule.due.keys().filter_map(|uid| Some((*uid, users.get(uid)?.user.as_ref()?.name.clone()))).collect();
}

/// The background refresh of user policy (see the module).
fn user_refresh_loop(sys: &Sys, shared: &Mutex<Watched>) {
    let mut schedule = UserSchedule::default();
    // uid -> the domain user, looked up when first seen and before each refresh.
    let mut users: BTreeMap<u32, Known> = BTreeMap::new();
    loop {
        std::thread::sleep(USER_POLL);
        share_with_watch(shared, &mut schedule, &users);
        user_tick(sys, &mut schedule, &mut users, &mut |user| {
            let r = crate::update_user_background(sys, user, USER_LOCK_WAIT_SECS)?;
            let errors = r.errors.len() + r.extensions.iter().filter(|x| x.status == crate::cse::CseStatus::Error).count();
            log::info!("user policy refresh for {}: {} GPO(s) applied, {errors} error(s)", user.name, r.applied.len());
            Ok(())
        });
    }
}

/// One look at who is logged on: refreshes the users that are due with
/// `refresh`, one after the other (each takes the refresh lock on its own, so
/// a logon waiting for it gets it in between). A failure, even a panic, is
/// logged, and the next user's turn comes all the same; a refresh that gave
/// way to a logon is due again in two minutes; a lookup that failed is tried
/// again later.
pub fn user_tick(sys: &Sys, schedule: &mut UserSchedule, users: &mut BTreeMap<u32, Known>, refresh: &mut dyn FnMut(&UserInfo) -> Result<()>) {
    let present = match crate::sessions::logged_on_uids(sys) {
        Ok(p) => p,
        Err(e) => {
            log::debug!("cannot read logind's sessions ({e}); no background refresh of user policy now");
            return;
        }
    };
    users.retain(|uid, _| present.contains(uid));
    let machine = rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default();
    let now = Instant::now();
    let due = schedule.tick(now, &present, |uid| {
        let known = users.entry(uid).or_default();
        if known.needs_lookup(now) {
            known.record(uid, crate::pam::domain_user(sys, uid), now);
        }
        let delay = delay_for(sys, &machine, known.user.as_ref());
        if let (Some(u), Some(d)) = (known.user.as_ref(), delay) {
            log::info!("{} is logged on: next background refresh of their policy in {} minutes", u.name, d.as_secs() / 60);
        }
        delay
    });
    for uid in due {
        // Looked up again: the name may have changed, the account may be gone.
        let found = crate::pam::domain_user(sys, uid);
        let failed = found.is_err();
        let known = users.entry(uid).or_default();
        known.record(uid, found, Instant::now());
        let (user, backoff) = (known.user.clone(), known.backoff);
        let mut again = failed.then_some(backoff);
        if let Some(u) = user.as_ref().filter(|u| delay_for(sys, &machine, Some(u)).is_some()) {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| refresh(u))) {
                Ok(Ok(())) => {}
                Ok(Err(e)) if e.downcast_ref::<crate::engine::Yielded>().is_some() => {
                    log::info!("background refresh of {}'s policy {e}; again in {} minutes", u.name, YIELD_RETRY.as_secs() / 60);
                    again = Some(YIELD_RETRY);
                }
                Ok(Err(e)) => log::warn!("user policy for {} not refreshed: {e:#}", u.name),
                Err(p) => log::error!("user policy refresh for {} failed ({}); going on with the others", u.name, panic_text(&*p)),
            }
        }
        // The user's own RSOP may have changed the interval.
        let machine = rsop::load(sys, "machine").ok().flatten().map(|r| r.native).unwrap_or_default();
        schedule.done(uid, Instant::now(), again.or_else(|| delay_for(sys, &machine, user.as_ref())));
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

    /// SSSD knows these users, and the system resolves their uids to them.
    fn domain_users(fake: &testing::FakeRunner, users: &[(u32, &str)]) {
        for (uid, name) in users {
            let line = format!("{name}:*:{uid}:{uid}::/home/{name}:/bin/bash\n");
            fake.respond(&format!("getent -s sss passwd {uid}"), 0, &line);
            fake.respond(&format!("getent passwd {uid}"), 0, &line);
        }
    }

    /// A lookup that failed (SSSD not answering) is not taken for "no domain
    /// user" for the rest of the session: it is tried again, less and less often.
    #[test]
    fn failed_lookups_are_tried_again() {
        let (_d, sys, fake) = testing::sys();
        logind(&sys, "2", 1500, "user", "active");
        fake.respond("getent -s sss passwd 1500", 1, "");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_none() && users[&1500].user.is_none());
        let first = users[&1500].retry.unwrap();
        assert!(first > Instant::now() + Duration::from_secs(4 * 60));
        // Not before the retry is due.
        domain_users(&fake, &[(1500, "jdoe")]);
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_none());
        // Due, and failing again: twice the wait.
        fake.respond("getent -s sss passwd 1500", 1, "");
        users.get_mut(&1500).unwrap().retry = Some(Instant::now() - Duration::from_secs(1));
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert_eq!(users[&1500].backoff, 2 * LOOKUP_RETRY);
        // SSSD answers: scheduled.
        domain_users(&fake, &[(1500, "jdoe")]);
        users.get_mut(&1500).unwrap().retry = Some(Instant::now() - Duration::from_secs(1));
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        assert!(s.next(1500).is_some() && users[&1500].user.is_some());
        // Failing right before a refresh: no refresh, tried again after the wait.
        fake.respond("getent -s sss passwd 1500", 1, "");
        s.due.values_mut().for_each(|t| *t = Instant::now() - Duration::from_secs(1));
        let mut refreshed = 0;
        user_tick(&sys, &mut s, &mut users, &mut |_| {
            refreshed += 1;
            Ok(())
        });
        assert_eq!(refreshed, 0);
        let next = s.next(1500).unwrap();
        assert!(next > Instant::now() + Duration::from_secs(4 * 60) && next < Instant::now() + Duration::from_secs(6 * 60));
    }

    /// A refresh that panics is logged and the next user's goes on; one that
    /// gave way to a logon is due again in two minutes.
    #[test]
    fn a_panic_or_a_logon_does_not_stop_the_others() {
        let (_d, sys, fake) = testing::sys();
        domain_users(&fake, &[(1500, "jdoe"), (1600, "asmith"), (1700, "bob")]);
        logind(&sys, "2", 1500, "user", "active");
        logind(&sys, "3", 1600, "user", "active");
        logind(&sys, "4", 1700, "user", "active");
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        s.due.values_mut().for_each(|t| *t = Instant::now() - Duration::from_secs(1));
        let mut refreshed = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            match u.name.as_str() {
                "jdoe" => panic!("a bug"),
                "asmith" => Err(crate::engine::Yielded.into()),
                _ => Ok(()),
            }
        });
        assert_eq!(refreshed, ["jdoe", "asmith", "bob"]);
        let soon = Instant::now() + Duration::from_secs(3 * 60);
        assert!(s.next(1500).unwrap() > soon, "jdoe: the usual interval");
        assert!(s.next(1600).unwrap() < soon, "asmith: again shortly");
        assert!(s.next(1700).unwrap() > soon);
    }

    #[test]
    fn a_thread_that_stops_is_started_again() {
        let mut calls = 0;
        let runs = supervise("test", Duration::ZERO, Some(3), || {
            calls += 1;
            if calls < 3 {
                panic!("run {calls}");
            }
        });
        assert_eq!((runs, calls), (3, 3));
        assert_eq!(panic_text(&*std::panic::catch_unwind(|| panic!("x {}", 1)).unwrap_err()), "x 1");
    }

    /// Domain users with an open session are refreshed when due; local
    /// accounts, closing and background sessions are not; one user's failure
    /// does not stop the next.
    #[test]
    fn only_logged_on_domain_users_are_refreshed() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file("/etc/passwd", b"admin:x:1000:1000::/home/admin:/bin/bash\n", 0o644).unwrap();
        domain_users(&fake, &[(1000, "admin"), (1500, "jdoe"), (1600, "asmith"), (1700, "bob"), (1800, "carol")]);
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

    // ---------------------------------------------------------------- change watch

    use crate::engine::Engine;
    use crate::source::testing::Fixture;
    use crate::source::Snapshot;
    use lgp_core::gplink::GpLink;
    use lgp_core::gpo::Gpo;
    use lgp_core::resolve::{Som, SomKind};
    use lgp_core::sid::{Sid, AUTHENTICATED_USERS};

    const DOMAIN: &str = "DC=corp,DC=example,DC=com";
    const LINUX_OU: &str = "OU=Linux,DC=corp,DC=example,DC=com";

    fn link(guid: &str) -> GpLink {
        GpLink { gpo_dn: format!("CN={guid},CN=Policies,CN=System,{DOMAIN}"), guid: guid.into(), options: 0 }
    }

    /// A domain with "Default Domain Policy" {A} on the domain and "Linux
    /// Baseline" {B} on the Linux OU.
    fn domain() -> Snapshot {
        let gpo = |guid: &str, name: &str| (guid.to_owned(), Gpo { guid: guid.into(), display_name: name.into(), version: 1, ..Default::default() });
        Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: format!("CN=LINUX01,{LINUX_OU}"),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            soms: vec![
                Som { dn: DOMAIN.into(), kind: SomKind::Domain, links: vec![link("{A}")], block_inheritance: false },
                Som { dn: LINUX_OU.into(), kind: SomKind::Ou, links: vec![link("{B}")], block_inheritance: false },
            ],
            gpos: [gpo("{A}", "Default Domain Policy"), gpo("{B}", "Linux Baseline")].into_iter().collect(),
            ..Default::default()
        }
    }

    fn refresh_machine_from(sys: &Sys, src: &Fixture) {
        Engine::new(sys, None).refresh(Some(src), &Principal::Machine, None, vec![]).unwrap();
    }

    fn refresh_user_from(sys: &Sys, src: &Fixture, name: &str, uid: u32) {
        let user = UserInfo { name: name.into(), uid, gid: uid, home: format!("/home/{name}") };
        Engine::new(sys, None).refresh(Some(src), &Principal::User { name: name.into(), ccache: None }, Some(&user), vec![]).unwrap();
    }

    /// What a [`watch_tick`] did, in order: `wait <seconds>` and `refresh`.
    fn tick(sys: &Sys, shared: &Mutex<Watched>, src: &Fixture) -> Vec<String> {
        let events = std::cell::RefCell::new(Vec::new());
        watch_tick(sys, shared, &mut |users| Ok(poll(sys, src, users)), &mut |d| events.borrow_mut().push(format!("wait {}", d.as_secs())), &mut || {
            events.borrow_mut().push("refresh".into())
        });
        events.into_inner()
    }

    fn waited_then_refreshed(events: &[String]) -> bool {
        matches!(events, [w, r] if r == "refresh" && w.strip_prefix("wait ").and_then(|s| s.parse::<u64>().ok()).is_some_and(|s| s <= 120))
    }

    #[test]
    fn the_watch_rule_and_its_jitter() {
        assert!(!watch_due(Some("0123456789abcdef"), "0123456789abcdef"));
        assert!(watch_due(Some("0123456789abcdef"), "fedcba9876543210"));
        assert!(watch_due(None, "0123456789abcdef"), "never refreshed online: refresh");
        // AC6: 0 to 120 seconds, both ends included.
        assert_eq!(watch_jitter(0), Duration::ZERO);
        assert_eq!(watch_jitter(120), WATCH_JITTER_MAX);
        assert_eq!(watch_jitter(121), Duration::ZERO);
        for r in [1, 7, 119, 1_000_003, u64::MAX, random(), random()] {
            assert!(watch_jitter(r) <= Duration::from_secs(120), "{r}");
        }
    }

    /// AC4: Not Configured = every 5 minutes, Enabled = its interval, Disabled
    /// or "Turn off background refresh of Group Policy" = off.
    #[test]
    fn the_watch_interval_follows_the_policies() {
        let n = |m: Option<u32>, disabled: bool, bg_off: bool| NativeSettings {
            change_watch_minutes: m,
            change_watch_disabled: disabled,
            background_refresh_disabled: bg_off,
            ..Default::default()
        };
        assert_eq!(n(None, false, false).change_watch(), Some(5));
        assert_eq!(n(Some(15), false, false).change_watch(), Some(15));
        assert_eq!(n(Some(0), false, false).change_watch(), Some(1));
        assert_eq!(n(Some(5000), false, false).change_watch(), Some(1440));
        assert_eq!(n(None, true, false).change_watch(), None);
        assert_eq!(n(Some(15), false, true).change_watch(), None);
    }

    /// AC1, AC2, AC6: an unchanged directory refreshes nothing; a GPO edited,
    /// a link added or removed, Block Inheritance or a GPO's flags changed
    /// refresh the computer, after the random wait; once refreshed, quiet again.
    #[test]
    fn a_change_in_the_computers_gpos_refreshes_it_after_the_jitter() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        assert!(rsop::load(&sys, "machine").unwrap().unwrap().watch_fingerprint.is_some());
        assert_eq!(poll(&sys, &src, &BTreeMap::new()), Changed::default());
        assert!(tick(&sys, &shared, &src).is_empty(), "AC1: nothing changed, nothing ran");

        type Change = (&'static str, fn(&mut Snapshot));
        let changes: Vec<Change> = vec![
            ("versionNumber", |s| s.gpos.get_mut("{B}").unwrap().version = 2),
            ("new link", |s| s.soms[1].links.push(link("{C}"))),
            ("removed link", |s| s.soms[0].links.clear()),
            ("gPOptions", |s| s.soms[1].block_inheritance = true),
            ("flags", |s| s.gpos.get_mut("{A}").unwrap().flags = 2),
        ];
        for (what, change) in changes {
            change(&mut src.snap);
            let events = tick(&sys, &shared, &src);
            assert!(waited_then_refreshed(&events), "{what}: {events:?}");
            // The refresh saves what it applied; the next check is quiet.
            refresh_machine_from(&sys, &src);
            assert!(tick(&sys, &shared, &src).is_empty(), "{what}: refreshed again");
        }
        assert!(watched(&shared).due.is_empty(), "no user is due");
    }

    /// AC3: a change in one logged-on user's GPOs makes only that user due,
    /// within the jitter, and the refresh runs in the user refresh's own tick.
    #[test]
    fn a_change_in_a_users_gpos_makes_only_that_user_due() {
        let (_d, sys, fake) = testing::sys();
        domain_users(&fake, &[(1500, "jdoe"), (1600, "asmith")]);
        logind(&sys, "2", 1500, "user", "active");
        logind(&sys, "3", 1600, "user", "active");
        let staff = |name: &str| Snapshot { principal_dn: format!("CN={name},OU=Staff,{DOMAIN}"), ..domain() };
        let mut src = Fixture::new(&sys, domain());
        src.users.insert("jdoe".into(), staff("jdoe"));
        src.users.insert("asmith".into(), staff("asmith"));
        refresh_machine_from(&sys, &src);
        refresh_user_from(&sys, &src, "jdoe", 1500);
        refresh_user_from(&sys, &src, "asmith", 1600);

        // The user refresh schedules both (90 minutes away) and shares them with the watch.
        let shared = Mutex::new(Watched::default());
        let (mut s, mut users) = (UserSchedule::default(), BTreeMap::new());
        user_tick(&sys, &mut s, &mut users, &mut |_| Ok(()));
        share_with_watch(&shared, &mut s, &users);
        assert_eq!(watched(&shared).users, BTreeMap::from([(1500, "jdoe".to_owned()), (1600, "asmith".to_owned())]));
        assert!(tick(&sys, &shared, &src).is_empty());
        assert!(watched(&shared).due.is_empty());

        // jdoe's GPO is edited: jdoe is due within two minutes; asmith and the computer are not.
        src.users.get_mut("jdoe").unwrap().gpos.get_mut("{B}").unwrap().version = 2;
        let before = Instant::now();
        assert!(tick(&sys, &shared, &src).is_empty(), "the computer is not refreshed");
        let due: Vec<(u32, Instant)> = watched(&shared).due.iter().map(|(u, t)| (*u, *t)).collect();
        assert_eq!(due.iter().map(|(u, _)| *u).collect::<Vec<_>>(), vec![1500]);
        assert!(due[0].1 >= before && due[0].1 <= Instant::now() + WATCH_JITTER_MAX);

        share_with_watch(&shared, &mut s, &users);
        assert!(watched(&shared).due.is_empty(), "handed over");
        assert!(s.next(1500).unwrap() <= Instant::now() + WATCH_JITTER_MAX);
        assert!(s.next(1600).unwrap() > Instant::now() + Duration::from_secs(89 * 60));
        // When it is due, the normal user refresh runs it (and only it).
        s.due.insert(1500, Instant::now() - Duration::from_secs(1));
        let mut refreshed = Vec::new();
        user_tick(&sys, &mut s, &mut users, &mut |u| {
            refreshed.push(u.name.clone());
            Ok(())
        });
        assert_eq!(refreshed, ["jdoe"]);
        assert!(s.next(1500).unwrap() > Instant::now() + Duration::from_secs(89 * 60), "back to the usual interval");
    }

    /// Under loopback a user's GPOs come from the computer's chain too: a
    /// change there makes the user due as well.
    #[test]
    fn under_loopback_the_computers_chain_counts_for_users() {
        let (_d, sys, _fake) = testing::sys();
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        let mut machine = rsop::load(&sys, "machine").unwrap().unwrap();
        machine.native.loopback_mode = Some(1);
        rsop::save(&sys, "machine", &machine).unwrap();
        refresh_user_from(&sys, &src, "jdoe", 1500);
        let users = BTreeMap::from([(1500, "jdoe".to_owned())]);
        assert_eq!(poll(&sys, &src, &users), Changed::default(), "the saved fingerprint has both chains");
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        assert_eq!(poll(&sys, &src, &users), Changed { machine: true, users: vec![1500] });
    }

    /// AC4: off by policy, the watch reads nothing (no kinit, no LDAP); on, it
    /// goes to the domain.
    #[test]
    fn a_watch_that_is_off_reads_nothing() {
        let (_d, sys, fake) = testing::sys();
        sys.write_file(
            crate::config::CONFIG_PATH,
            b"domain = \"corp.example.com\"\nrealm = \"CORP.EXAMPLE.COM\"\ncomputer_account = \"LINUX01$\"\nkeytab = \"/etc/krb5.keytab\"\n",
            0o644,
        )
        .unwrap();
        crate::config::Config::require(&sys).unwrap();
        let shared = Mutex::new(Watched::default());
        let mut ran = false;
        let mut check = |native: NativeSettings| {
            let mut r = rsop::load(&sys, "machine").unwrap().unwrap_or_else(|| {
                refresh_machine_from(&sys, &Fixture::new(&sys, domain()));
                rsop::load(&sys, "machine").unwrap().unwrap()
            });
            r.native = native;
            rsop::save(&sys, "machine", &r).unwrap();
            fake.log.lock().unwrap().clear();
            watch_tick(&sys, &shared, &mut |users| poll_domain(&sys, users), &mut |_| {}, &mut || ran = true);
            fake.commands()
        };
        assert_eq!(check(NativeSettings { change_watch_disabled: true, ..Default::default() }), Vec::<String>::new());
        assert_eq!(check(NativeSettings { background_refresh_disabled: true, ..Default::default() }), Vec::<String>::new());
        let on = check(NativeSettings::default());
        assert!(on.iter().any(|c| c.starts_with("kinit")), "{on:?}");
        assert!(!ran, "the fake domain answered nothing useful: no refresh");
    }

    /// AC5: a poll that fails (no domain controller, kinit failing) triggers
    /// nothing, for the computer or for users.
    #[test]
    fn a_failed_poll_triggers_nothing() {
        let (_d, sys, _fake) = testing::sys();
        let shared = Mutex::new(Watched::default());
        watched(&shared).users.insert(1500, "jdoe".into());
        let mut src = Fixture::new(&sys, domain());
        refresh_machine_from(&sys, &src);
        src.snap.gpos.get_mut("{B}").unwrap().version = 2;
        // Connecting fails.
        let (mut waited, mut refreshed) = (false, false);
        watch_tick(&sys, &shared, &mut |_| anyhow::bail!("cannot authenticate as LINUX01$"), &mut |_| waited = true, &mut || refreshed = true);
        assert!(!waited && !refreshed);
        // Connected, but every read fails.
        src.fail = true;
        assert!(tick(&sys, &shared, &src).is_empty());
        assert!(watched(&shared).due.is_empty());
        // Back: the change is seen.
        src.fail = false;
        assert!(waited_then_refreshed(&tick(&sys, &shared, &src)));
    }
}
