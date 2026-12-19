//! The domain controller `lgp join --dc` used, for the first computer refresh
//! only: join starts lgp.service, whose `ExecStartPre=lgp update` runs in
//! another process and reads lgp.toml, where `--dc` is not written (issue #69).
//! The new computer account may not have reached the other domain controllers
//! yet, so that refresh asks the one the join used first, like a preferred one
//! (falling back to discovery with one warning). A one-shot file in lgp's
//! runtime folder carries it: the computer refresh takes it (removes it before
//! using it); a user's refresh, the change watch and the PAM hook never read it.

use crate::sys::Sys;
use serde::{Deserialize, Serialize};
use std::io::Read;

/// The one-shot file, root's only (0600), in /run: a reboot forgets it.
pub const JOIN_DC: &str = "/run/lgp/join-dc";

/// How long after the join the file holds: the first refresh runs at once
/// (`systemctl start lgp.service`); one later is not the join's.
pub const FRESH_SECS: u64 = 10 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct JoinDc {
    domain: String,
    dc: String,
    /// When join wrote it, in seconds since the epoch.
    at: u64,
}

/// Join's part: `dc` (its `--dc`) for the first refresh of `domain`.
pub fn write(sys: &Sys, domain: &str, dc: &str, now: u64) -> anyhow::Result<()> {
    sys.create_dir_all("/run/lgp")?;
    let body = serde_json::to_vec(&JoinDc { domain: domain.to_owned(), dc: dc.to_owned(), at: now })?;
    // write_file replaces the path (a new file renamed over it): never written through a symlink.
    sys.write_file(JOIN_DC, &body, 0o600)
}

/// The first computer refresh's part: the domain controller the join of
/// `domain` used, when the file is join's, fresh and about `domain`. The file
/// goes in every case, before the domain controller is used: a symlink, or a
/// file that is stale or about another domain, is ignored; one that cannot be
/// removed is not used (it would hold every refresh to it), with one warning
/// for the process. None there, or no runtime folder, is said by nobody.
pub fn take(sys: &Sys, domain: &str, now: u64) -> Option<String> {
    let path = sys.path(JOIN_DC);
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        // No symlink followed, and no wait on a fifo.
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)
    };
    let read = match opened {
        Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => {
            let mut body = Vec::new();
            f.take(4096).read_to_end(&mut body).ok().and_then(|_| serde_json::from_slice::<JoinDc>(&body).ok())
        }
        // None there (a /run/lgp that is no folder holds none either).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR) => return None,
        _ => None,
    };
    if let Err(e) = sys.remove_file(JOIN_DC) {
        // Not used: a file that stays would hold every refresh to it. Said
        // once for the process (the daemon refreshes again and again).
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            log::debug!("{e:#}");
        } else {
            log::warn!("{e:#}: the domain controller lgp join used is not asked first");
        }
        return None;
    }
    match read {
        Some(j) if j.domain.eq_ignore_ascii_case(domain) && now >= j.at && now - j.at <= FRESH_SECS => Some(j.dc),
        Some(j) => {
            log::debug!("{JOIN_DC}: ignored (domain {}, written at {}, now {now})", j.domain, j.at);
            None
        }
        None => {
            log::debug!("{JOIN_DC}: ignored (not a file lgp join wrote)");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Taken once, fresh and of the domain only; a stale, foreign or
    /// unreadable file and a symlink are ignored and removed (a symlink's
    /// target untouched).
    #[test]
    fn the_file_is_taken_once_and_only_when_it_is_joins() {
        let (_d, sys, _fake) = crate::sys::testing::sys();
        let t = 1_000_000;
        write(&sys, "example.test", "dcb.example.test", t).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(sys.path(JOIN_DC)).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(take(&sys, "EXAMPLE.test", t + FRESH_SECS).as_deref(), Some("dcb.example.test"));
        assert!(!sys.exists(JOIN_DC));
        assert_eq!(take(&sys, "example.test", t), None, "once");

        for (domain, at) in [("other.test", t), ("example.test", t - FRESH_SECS - 1), ("example.test", t + 60)] {
            write(&sys, domain, "dcb.example.test", at).unwrap();
            assert_eq!(take(&sys, "example.test", t), None, "{domain} at {at}");
            assert!(!sys.exists(JOIN_DC));
        }
        sys.write_file(JOIN_DC, b"dcb.example.test", 0o600).unwrap();
        assert_eq!(take(&sys, "example.test", t), None);
        assert!(!sys.exists(JOIN_DC));

        let target = sys.path("/etc/target");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, br#"{"domain":"example.test","dc":"evil.example.test","at":1000000}"#).unwrap();
        std::os::unix::fs::symlink(&target, sys.path(JOIN_DC)).unwrap();
        assert_eq!(take(&sys, "example.test", t), None);
        assert!(std::fs::symlink_metadata(sys.path(JOIN_DC)).is_err(), "the link removed");
        assert!(target.exists(), "its target kept");
    }
}
