//! Background refresh, honoring the native Windows settings
//! "Set Group Policy refresh interval for computers" (default 90 minutes,
//! random offset up to 30) and "Turn off background refresh of Group Policy".
//! Beside it, the daemon watches logon sessions for the logoff work the PAM
//! close hook cannot do ([`crate::sessions`]).

use crate::rsop;
use crate::sys::Sys;
use anyhow::Result;
use std::time::Duration;

/// Seconds until the next refresh: interval plus a random part of the offset.
pub fn next_delay(interval_minutes: Option<u32>, offset_minutes: Option<u32>, random: u64) -> u64 {
    // Windows allows 0 (= every 7 seconds); treat it as one minute.
    let interval = u64::from(interval_minutes.unwrap_or(90).clamp(1, 44_640)) * 60;
    let offset = u64::from(offset_minutes.unwrap_or(30).min(1440)) * 60;
    interval + if offset == 0 { 0 } else { random % (offset + 1) }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays() {
        assert_eq!(next_delay(None, Some(0), 12345), 90 * 60);
        let d = next_delay(None, None, 7);
        assert!((90 * 60..=120 * 60).contains(&d));
        assert_eq!(next_delay(Some(0), Some(0), 1), 60);
        assert_eq!(next_delay(Some(30), Some(10), 601), 30 * 60);
    }
}
