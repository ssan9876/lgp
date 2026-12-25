//! Client-side extensions (CSEs): one per policy area, as on Windows.
//!
//! Each CSE reads the merged settings and makes the system match them. It is
//! called on every refresh, including when its policies are Not Configured,
//! so it can undo what it did before: a CSE must converge to "nothing
//! managed" when it has no settings.

pub mod certs;
pub mod environment;
pub mod firewall;
pub mod gnome;
pub mod gpp;
pub mod groups;
pub mod journald;
pub mod kernel;
pub mod logon;
pub mod mac;
pub mod messages;
pub mod packages;
pub mod pwquality;
pub mod scripts;
pub mod security;
pub mod services;
pub mod ssh;
pub mod sudo;
pub mod time;
pub mod updates;

use crate::config::Config;
use crate::distro::Distro;
use crate::source::Directory;
use crate::state::{self, DesiredFile, State};
use crate::sys::{systemctl, Sys};
use anyhow::{bail, Result};
use lgp_core::defs::Settings;
use lgp_core::gpo::Scope;
use lgp_core::resolve::AppliedGpo;
use lgp_core::sid::Sid;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A GPO that applies, with its local SYSVOL copy.
#[derive(Debug, Clone)]
pub struct GpoDir {
    pub applied: AppliedGpo,
    pub dir: PathBuf,
}

/// The user whose policy is being processed (user-scope CSEs only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// A computer or user as Active Directory describes it, for item-level targeting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// sAMAccountName (`LINUX01$`, `jdoe`).
    pub name: String,
    pub dn: Option<String>,
    pub sid: Option<Sid>,
    /// Token SIDs (own SID, nested groups, well-known); `None` when unknown
    /// (no refresh has reached the domain yet).
    pub sids: Option<Vec<Sid>>,
}

/// Who policy is being processed for: what item-level targeting looks at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub computer: Identity,
    /// The user (user refreshes only).
    pub user: Option<Identity>,
    /// The computer's AD site.
    pub site: Option<String>,
    /// The domain was not reached: the GPO list comes from the last refresh and
    /// the cache, so a GPO missing from `gpo_dirs` may still apply.
    pub offline: bool,
    /// The user refresh runs at the user's logon (the PAM session hook).
    pub logon: Option<Logon>,
    /// `lgp leave`: everything lgp set is being removed, also preference values
    /// that would stay (tattooed) but live only in lgp's own files.
    pub leaving: bool,
}

/// A user's logon, as the PAM session hook sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Logon {
    /// The user's Kerberos credential cache (`KRB5CCNAME`); `None` when the logon
    /// left none in the PAM environment (an SSH logon with a key, for example).
    pub ccache: Option<String>,
    /// The logind session lgp recorded for this logon ([`crate::sessions`]);
    /// `None` outside logind: what the logon sets up then stays until reboot.
    pub session: Option<String>,
}

pub struct CseCtx<'a> {
    pub sys: &'a Sys,
    pub settings: Settings<'a>,
    pub state: &'a mut State,
    pub distro: &'a Distro,
    pub cfg: Option<&'a Config>,
    pub directory: Option<&'a dyn Directory>,
    pub gpo_dirs: &'a [GpoDir],
    pub user: Option<&'a UserInfo>,
    pub target: &'a Target,
    pub changes: Vec<String>,
    pub warnings: Vec<String>,
    /// Per-item outcomes (Group Policy Preferences) for `lgp result`.
    pub items: Vec<gpp::ItemResult>,
    /// Owner tag for managed files and state.
    pub owner: String,
}

impl<'a> CseCtx<'a> {
    /// Makes the files this CSE owns exactly `desired` (see [`state::sync_files`]).
    pub fn sync_files(&mut self, desired: &[DesiredFile]) -> Result<bool> {
        state::sync_files(self.sys, self.state, &self.owner, desired, &mut self.changes, None)
    }

    /// Like [`CseCtx::sync_files`], but runs `validate` after writing and rolls
    /// everything back if it fails.
    pub fn sync_files_validated(&mut self, desired: &[DesiredFile], validate: &dyn Fn(&Sys) -> Result<()>) -> Result<bool> {
        let sys = self.sys;
        let check = || validate(sys);
        state::sync_files(sys, self.state, &self.owner, desired, &mut self.changes, Some(&check))
    }

    /// Like [`CseCtx::sync_files`], but returns the paths whose content changed, so
    /// that a CSE reloads only the services that read them.
    pub fn sync_files_changed(&mut self, desired: &[DesiredFile]) -> Result<Vec<String>> {
        let paths: std::collections::BTreeSet<String> = desired.iter().map(|d| d.path.clone()).chain(self.state.owned_by(&self.owner)).collect();
        let before = paths.iter().map(|p| self.sys.read_opt(p)).collect::<Result<Vec<_>>>()?;
        self.sync_files(desired)?;
        let mut changed = Vec::new();
        for (p, b) in paths.into_iter().zip(before) {
            if self.sys.read_opt(&p)? != b {
                changed.push(p);
            }
        }
        Ok(changed)
    }

    /// The file at `path` as it was before lgp managed it: lgp's backup while it
    /// manages the file (`None` if lgp created it), otherwise the file as it is now.
    /// A CSE that edits a distribution's file builds its managed copy from this, so
    /// releasing the file restores the original byte for byte.
    pub fn original(&self, path: &str) -> Result<Option<Vec<u8>>> {
        match self.state.files.get(path).map(|m| m.backup.as_deref()) {
            Some(None) => Ok(None),
            Some(Some(backup)) => match self.sys.read_opt(backup)? {
                Some(b) => Ok(Some(b)),
                None => self.sys.read_opt(path),
            },
            None => self.sys.read_opt(path),
        }
    }
}

pub enum Outcome {
    Applied,
    NotApplicable(String),
}

/// Whether an extension runs over a slow link to the DC (see
/// [`crate::engine::slow_link_skips`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowLink {
    Process,
    /// Not run at all on a slow link, keeping what it applied before, unless
    /// "Allow processing across a slow network connection" is checked for the
    /// Windows extension with this GUID (its `NoSlowLink` = 0).
    Skip(&'static str),
}

pub trait Cse {
    /// Stable short id (state keys, logs).
    fn id(&self) -> &'static str;
    /// Display name for `lgp result`.
    fn name(&self) -> &'static str;
    fn scope(&self) -> Scope;
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome>;
    /// Heavy extensions (installing software, running scripts) wait for a fast link.
    fn slow_link(&self) -> SlowLink {
        SlowLink::Process
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CseStatus {
    Ok,
    NotApplicable,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CseResult {
    pub id: String,
    pub name: String,
    pub status: CseStatus,
    #[serde(default)]
    pub changes: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub detail: Option<String>,
    /// Preference items and what happened to each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<gpp::ItemResult>,
}

/// All CSEs, in processing order: trusted roots first (packages may come from
/// a repository behind an internal CA), then software (later CSEs may configure
/// what it installs), scripts last.
pub fn all() -> Vec<Box<dyn Cse>> {
    vec![
        Box::new(certs::TrustedRoots),
        Box::new(packages::Packages),
        Box::new(gpp::local_users_groups::LocalUsersGroups),
        Box::new(gpp::local_users_groups::LocalUsersGroupsUser),
        Box::new(gpp::drives::DriveMaps),
        Box::new(services::Services),
        Box::new(ssh::Ssh),
        Box::new(sudo::Sudo),
        Box::new(logon::Logon),
        Box::new(messages::Messages),
        Box::new(kernel::Sysctl),
        Box::new(kernel::Modules),
        Box::new(gpp::environment::EnvironmentPrefs),
        Box::new(environment::Environment),
        Box::new(gpp::environment::EnvironmentPrefsUser),
        Box::new(environment::EnvironmentUser),
        Box::new(gpp::folders::Folders),
        Box::new(gpp::folders::FoldersUser),
        Box::new(gpp::files::Files),
        Box::new(gpp::files::FilesUser),
        Box::new(gpp::shortcuts::Shortcuts),
        Box::new(gpp::shortcuts::ShortcutsUser),
        Box::new(pwquality::PasswordQuality),
        Box::new(security::SecuritySettings),
        Box::new(mac::MacMode),
        Box::new(gnome::Gnome),
        Box::new(gnome::GnomeUser),
        Box::new(time::TimeSync),
        Box::new(updates::AutomaticUpdates),
        Box::new(journald::Journald),
        Box::new(firewall::Firewall),
        Box::new(gpp::scheduled_tasks::ScheduledTasks),
        Box::new(gpp::scheduled_tasks::ScheduledTasksUser),
        Box::new(scripts::MachineScripts),
        Box::new(scripts::UserScripts),
    ]
}

/// Runs one CSE and turns its outcome into a report line. A record it failed on
/// because it did not read goes into `State::unreadable`, for `lgp leave`.
pub fn run(cse: &dyn Cse, mut ctx: CseCtx) -> CseResult {
    let outcome = cse.apply(&mut ctx);
    let (status, detail) = match outcome {
        Ok(Outcome::Applied) => (CseStatus::Ok, None),
        Ok(Outcome::NotApplicable(why)) => (CseStatus::NotApplicable, Some(why)),
        Err(e) => {
            if let Some(u) = e.chain().find_map(|c| c.downcast_ref::<state::UnreadableRecord>()) {
                ctx.state.unreadable.insert(u.id.clone());
            }
            log::error!("{}: {e:#}", cse.name());
            (CseStatus::Error, Some(format!("{e:#}")))
        }
    };
    for c in &ctx.changes {
        log::info!("{}: {c}", cse.name());
    }
    for w in &ctx.warnings {
        log::warn!("{}: {w}", cse.name());
    }
    CseResult { id: cse.id().into(), name: cse.name().into(), status, changes: ctx.changes, warnings: ctx.warnings, detail, items: ctx.items }
}

/// `systemctl <verb> <unit>` (`restart` or `try-restart`), so that the service reads the
/// files lgp changed. A unit that is not there or masked counts as restarted, in every
/// extension alike: systemd starts nothing for it, so a failure would be retried at every
/// refresh and `lgp leave` would never finish (issues #43 and #110), and it reads the new
/// files whenever it does start. systemd 259 answers `try-restart` of a missing unit with
/// exit 5, "Unit ... not found.", and of a masked one with success; it refuses `restart`
/// of a masked one, and older ones may refuse `try-restart` too.
pub(crate) fn restart_unit(sys: &Sys, verb: &str, unit: &str) -> Result<()> {
    let out = sys.exec(systemctl([verb, unit]))?;
    if out.ok() {
        return Ok(());
    }
    let load = sys.query(systemctl(["show", "-p", "LoadState", "--value", unit]))?;
    if matches!(load.stdout.trim(), "not-found" | "masked") {
        return Ok(());
    }
    bail!("cannot restart {unit}: {}", out.error_text())
}

/// Header written at the top of every managed config file.
pub fn header(comment: &str, what: &str) -> String {
    format!(
        "{comment} Managed by Linux Group Policy (lgp): {what}.\n{comment} Changes made here are overwritten at the next policy refresh; change the GPO instead.\n"
    )
}

/// Accepts identifiers made of the given extra characters plus ASCII alphanumerics.
pub fn valid_name(s: &str, extra: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

#[cfg(test)]
pub mod testing {
    //! Helpers to run a CSE against a fake root with given Registry.pol entries.
    use super::*;
    use crate::sys::testing::{self as systest, FakeRunner};
    use lgp_core::defs::Definitions;
    use lgp_core::registry::{PolicyRegistry, Source};
    use lgp_core::regpol::{PolEntry, RegValue};

    pub struct Harness {
        pub dir: tempfile::TempDir,
        pub sys: Sys,
        pub fake: FakeRunner,
        pub state: State,
        pub reg: PolicyRegistry,
        pub distro: Distro,
        pub cfg: Config,
        pub gpo_dirs: Vec<GpoDir>,
        pub target: Target,
    }

    impl Harness {
        pub fn new() -> Self {
            let (dir, sys, fake) = systest::sys();
            Harness {
                dir,
                sys,
                fake,
                state: State::default(),
                reg: PolicyRegistry::new(),
                distro: Distro::from_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04"),
                cfg: Config {
                    domain: "corp.example.com".into(),
                    realm: "CORP.EXAMPLE.COM".into(),
                    computer_account: "LINUX01$".into(),
                    keytab: "/etc/krb5.keytab".into(),
                    domain_controller: None,
                    site: None,
                    sssd_domain: None,
                    network_timeout_secs: 5,
                },
                gpo_dirs: Vec::new(),
                target: Target {
                    computer: Identity {
                        name: "LINUX01$".into(),
                        dn: Some("CN=LINUX01,OU=Servers,OU=Linux,DC=corp,DC=example,DC=com".into()),
                        sid: Some(Sid::well_known("S-1-5-21-1-2-3-1600")),
                        sids: Some(vec![Sid::well_known("S-1-5-21-1-2-3-1600"), Sid::well_known("S-1-5-21-1-2-3-515")]),
                    },
                    user: None,
                    site: Some("Default-First-Site-Name".into()),
                    offline: false,
                    logon: None,
                    leaving: false,
                },
            }
        }

        pub fn file(&self, p: &str) -> Option<String> {
            std::fs::read_to_string(self.sys.path(p)).ok()
        }

        pub fn put(&self, p: &str, content: &str) {
            let path = self.sys.path(p);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }

        /// Enables policy `id` with element values; lists are given as `&[..]` of strings.
        pub fn enable(&mut self, id: &str, elems: &[(&str, Val)]) {
            let d = Definitions::builtin();
            let p = d.policy(id).unwrap();
            let key = d.policy_key(p);
            let mut e = vec![PolEntry::new(&key, &p.id, &RegValue::Dword(1))];
            for (eid, v) in elems {
                let el = p.elements.iter().find(|x| x.id() == *eid).unwrap();
                match v {
                    Val::List(items) => {
                        let lk = d.list_key(p, el);
                        e.push(PolEntry::delete_all_values(&lk));
                        for (i, it) in items.iter().enumerate() {
                            e.push(PolEntry::new(&lk, format!("Item{}", i + 1), &RegValue::String(it.to_string())));
                        }
                    }
                    Val::Pairs(items) => {
                        let lk = d.list_key(p, el);
                        e.push(PolEntry::delete_all_values(&lk));
                        for (k, val) in items.iter() {
                            e.push(PolEntry::new(&lk, *k, &RegValue::String(val.to_string())));
                        }
                    }
                    Val::Str(s) => e.push(PolEntry::new(&key, Definitions::element_value_name(p, el), &RegValue::String(s.to_string()))),
                    Val::Num(n) => e.push(PolEntry::new(&key, Definitions::element_value_name(p, el), &RegValue::Dword(*n))),
                    Val::Lines(l) => {
                        e.push(PolEntry::new(&key, Definitions::element_value_name(p, el), &RegValue::MultiString(l.iter().map(|s| s.to_string()).collect())))
                    }
                }
            }
            self.reg.apply(&e, &Source::new("{TEST}", "Test GPO"));
        }

        pub fn disable(&mut self, id: &str) {
            let d = Definitions::builtin();
            let p = d.policy(id).unwrap();
            self.reg.apply(&[PolEntry::new(d.policy_key(p), &p.id, &RegValue::Dword(0))], &Source::new("{TEST}", "Test GPO"));
        }

        pub fn clear(&mut self) {
            self.reg = PolicyRegistry::new();
        }

        pub fn run(&mut self, cse: &dyn Cse) -> CseResult {
            self.run_with(cse, None, None)
        }

        pub fn run_with(&mut self, cse: &dyn Cse, dir: Option<&dyn Directory>, user: Option<&UserInfo>) -> CseResult {
            self.run_as(cse, dir, user, cse.id())
        }

        /// A user-scope CSE as the engine runs it, with owner `<cse id>:<user>`.
        pub fn run_owned(&mut self, cse: &dyn Cse, user: Option<&UserInfo>, owner: &str) -> CseResult {
            self.run_as(cse, None, user, owner)
        }

        fn run_as(&mut self, cse: &dyn Cse, dir: Option<&dyn Directory>, user: Option<&UserInfo>, owner: &str) -> CseResult {
            let ctx = CseCtx {
                sys: &self.sys,
                settings: Settings::new(Definitions::builtin(), &self.reg),
                state: &mut self.state,
                distro: &self.distro,
                cfg: Some(&self.cfg),
                directory: dir,
                gpo_dirs: &self.gpo_dirs,
                user,
                target: &self.target,
                changes: Vec::new(),
                warnings: Vec::new(),
                items: Vec::new(),
                owner: owner.to_owned(),
            };
            run(cse, ctx)
        }
    }

    pub enum Val {
        Str(&'static str),
        Num(u32),
        List(&'static [&'static str]),
        Pairs(&'static [(&'static str, &'static str)]),
        Lines(&'static [&'static str]),
    }
}
