//! What lgp remembers of the preferred domain controller (`domain_controller`
//! in lgp.toml) between refreshes: that it did not answer, and whether a
//! refresh has said so. Without it every refresh, logon and change watch check
//! spent up to the network timeout on a domain controller that is gone, and
//! warned each time (issue #69). Kept in /run, so a reboot forgets it.
//!
//! While a failure is fresh ([`RECHECK_SECS`]) nobody asks the preferred domain
//! controller; after that a refresh or the watch asks it again, a logon never
//! while the failure is recorded (it would wait for it; a logon that finds no
//! record asks it, and records the failure). A refresh warns once when it
//! starts failing and once when it answers again; the watch only logs at
//! debug. A failure that cannot be recorded is said by every refresh it costs.

use crate::sys::Sys;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The record, runtime only.
pub const RECORD: &str = "/run/lgp/preferred-dc.json";

/// How long a failure stands before the preferred domain controller is asked
/// again: an hour, as often as the change watch finds a domain controller
/// again, and shorter than the default refresh interval (90 minutes).
pub const RECHECK_SECS: u64 = 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// The preferred domain controller this record is about.
    dc: String,
    /// It did not answer; false: it answered again after a failure a refresh
    /// said, which a refresh still has to say.
    down: bool,
    /// When it last failed, in seconds since the epoch.
    at: u64,
    /// Why, in one line.
    error: String,
    /// A refresh said the failure.
    said: bool,
}

/// Who connects to the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// A computer refresh, a user's background refresh, `lgp update`.
    Refresh,
    /// A user's refresh at logon (the PAM hook): the user waits for it.
    Logon,
    /// The change watch; `reused`: with a ticket it did not just get, which the
    /// domain may refuse though a new one works.
    Watch { reused: bool },
}

/// What a refresh says about the preferred domain controller, once for each
/// change: it stopped answering, or it answers again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// `unrecorded`: why the failure could not be recorded; then every
    /// refresh asks `dc` again, and says so each time.
    Down {
        dc: String,
        error: String,
        instead: String,
        unrecorded: Option<String>,
    },
    Back {
        dc: String,
    },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::Down { dc, error, instead, unrecorded } => {
                let again = match unrecorded {
                    None => format!("asking {dc} again after {} minutes", RECHECK_SECS / 60),
                    Some(why) => format!("asking {dc} again at the next refresh, as lgp cannot record the failure ({why})"),
                };
                write!(
                    f,
                    "{}",
                    super::discover::preferred_dc_warning(dc, error, &format!("reading from {instead}, which discovery found, instead, and {again}"))
                )
            }
            Note::Back { dc } => {
                write!(f, "the preferred domain controller {dc} (domain_controller in {}) answers again: reading from it", crate::config::CONFIG_PATH)
            }
        }
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The record about `dc`; one about another domain controller (lgp.toml
/// changed), or one that does not read, is none.
fn read(sys: &Sys, dc: &str) -> Option<Record> {
    let bytes = sys.read_opt(RECORD).ok().flatten()?;
    serde_json::from_slice::<Record>(&bytes).ok().filter(|r| r.dc.eq_ignore_ascii_case(dc))
}

/// Writes the record; the error, in one line, when it cannot.
fn write(sys: &Sys, r: &Record) -> Result<(), String> {
    let written = sys.create_dir_all("/run/lgp").and_then(|()| sys.write_file(RECORD, &serde_json::to_vec(r).unwrap_or_default(), 0o644));
    written.map_err(|e| {
        log::debug!("cannot record the preferred domain controller's state: {e:#}");
        format!("{e:#}").lines().next().unwrap_or_default().to_owned()
    })
}

fn remove(sys: &Sys) {
    if let Err(e) = sys.remove_file(RECORD) {
        log::debug!("{e:#}");
    }
}

/// Whether `asker` asks `dc` now: always, unless it failed; then a logon
/// never, the others once [`RECHECK_SECS`] have passed (or the clock went
/// back past the failure).
pub fn due(sys: &Sys, dc: &str, asker: Asker, now: u64) -> bool {
    match read(sys, dc) {
        Some(r) if r.down => asker != Asker::Logon && (now < r.at || now - r.at >= RECHECK_SECS),
        _ => true,
    }
}

/// `dc` did not answer: recorded, keeping whether this failure was said. A
/// record that cannot be written is the caller's to say ([`Note::Down`]'s
/// `unrecorded`), or nobody would.
pub fn failed(sys: &Sys, dc: &str, error: &str, now: u64) -> Result<(), String> {
    let said = read(sys, dc).is_some_and(|r| r.down && r.said);
    write(sys, &Record { dc: dc.to_owned(), down: true, at: now, error: error.to_owned(), said })
}

/// `dc` answered: forgotten, unless a refresh said it failed; then
/// [`Note::Back`] until a refresh says that too.
pub fn answered(sys: &Sys, dc: &str) -> Option<Note> {
    let r = read(sys, dc)?;
    if r.down && !r.said {
        remove(sys);
        return None;
    }
    if r.down {
        // Unwritten, the next refresh says it again: no harm.
        let _ = write(sys, &Record { down: false, said: false, ..r });
    }
    Some(Note::Back { dc: dc.to_owned() })
}

/// The failure of `dc` no refresh has said yet, with the domain controller
/// read from `instead`.
pub fn unsaid(sys: &Sys, dc: &str, instead: &str) -> Option<Note> {
    read(sys, dc).filter(|r| r.down && !r.said).map(|r| Note::Down { dc: r.dc, error: r.error, instead: instead.to_owned(), unrecorded: None })
}

/// A refresh said `note`: not again.
pub fn said(sys: &Sys, note: &Note) {
    match note {
        Note::Down { dc, .. } => {
            if let Some(r) = read(sys, dc).filter(|r| r.down) {
                // Unwritten, the next refresh says it again: no harm.
                let _ = write(sys, &Record { said: true, ..r });
            }
        }
        Note::Back { dc } => {
            if read(sys, dc).is_some_and(|r| !r.down) {
                remove(sys);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DC: &str = "dcb.example.test";

    /// A failure is said once, asked again after an hour (not by a logon while it is recorded),
    /// and its end is said once; a record of another domain controller is none.
    #[test]
    fn a_failure_is_said_once_and_asked_again_after_an_hour() {
        let (_d, sys, _fake) = crate::sys::testing::sys();
        let t = 1_000_000;
        assert!(due(&sys, DC, Asker::Logon, t), "nothing known: asked, also by a logon");
        failed(&sys, DC, "no answer", t).unwrap();
        for asker in [Asker::Refresh, Asker::Logon, Asker::Watch { reused: true }] {
            assert!(!due(&sys, DC, asker, t + RECHECK_SECS - 1), "{asker:?}");
        }
        assert!(due(&sys, DC, Asker::Refresh, t + RECHECK_SECS) && due(&sys, DC, Asker::Watch { reused: false }, t + RECHECK_SECS));
        assert!(!due(&sys, DC, Asker::Logon, t + 10 * RECHECK_SECS), "a logon does not ask it again while the failure is recorded");
        assert!(due(&sys, DC, Asker::Refresh, t - 1), "the clock went back");
        assert!(due(&sys, "dca.example.test", Asker::Logon, t), "another domain controller");

        let note = unsaid(&sys, DC, "dca.example.test").unwrap();
        assert_eq!(note, Note::Down { dc: DC.into(), error: "no answer".into(), instead: "dca.example.test".into(), unrecorded: None });
        assert!(
            note.to_string().contains("reading from dca.example.test, which discovery found, instead, and asking dcb.example.test again after 60 minutes"),
            "{note}"
        );
        said(&sys, &note);
        assert_eq!(unsaid(&sys, DC, "dca.example.test"), None, "said once");
        failed(&sys, DC, "still no answer", t + RECHECK_SECS).unwrap();
        assert_eq!(unsaid(&sys, DC, "dca.example.test"), None, "the same failure");
        assert!(!due(&sys, DC, Asker::Refresh, t + RECHECK_SECS + 1), "asked again an hour later");

        let back = answered(&sys, DC).unwrap();
        assert_eq!(back, Note::Back { dc: DC.into() });
        assert!(due(&sys, DC, Asker::Logon, t), "answering: asked");
        assert_eq!(answered(&sys, DC), Some(back.clone()), "until a refresh says it");
        said(&sys, &back);
        assert!(!sys.exists(RECORD));
        assert_eq!(answered(&sys, DC), None);

        // A failure no refresh said, then an answer: nothing to say.
        failed(&sys, DC, "no answer", t).unwrap();
        assert_eq!(answered(&sys, DC), None);
        assert!(!sys.exists(RECORD));
    }
}
