//! The facts the preference variables need for one refresh: lgp's side of
//! [`lgp_core::gpp::vars`], which holds the map itself (what each `%Name%` is
//! on Linux, in each scope).
//!
//! [`variables`] fills in the computer's NetBIOS name, the domain and, in
//! User Configuration, the user's name, home and XDG folders; the XDG folders
//! come from `~/.config/user-dirs.dirs`, read as the user (never as root),
//! bounded and with a timeout. [`ScopeVars`] adds whose rights the file
//! operations of that scope run with.

use super::fsops::{Fs, UserCreds};
use super::SysFacts;
use crate::cse::{CseCtx, UserInfo};
use crate::sys::Sys;
use lgp_core::gpo::Scope;
pub use lgp_core::gpp::vars::{normalize, quote, UserDirs, Vars, MAX_USER_DIRS};
use lgp_core::gpp::Facts;
use std::collections::BTreeSet;
use std::time::Duration;

/// The preference variables of `scope` in this refresh. In User
/// Configuration, `creds` are the rights `~/.config/user-dirs.dirs` is read
/// with (`None`: not read, the XDG defaults apply).
fn build(ctx: &CseCtx, scope: Scope, creds: Option<&UserCreds>) -> Vars {
    let none = BTreeSet::new();
    let computer = SysFacts::new(ctx, &none).computer_name(true).map(|n| n.to_ascii_uppercase());
    let domain = ctx.cfg.map(|c| c.domain.clone());
    let user = match scope {
        Scope::User => ctx.user.filter(|u| u.home.starts_with('/')).map(|u| {
            let home = u.home.trim_end_matches('/');
            let dirs = creds.map(|c| user_dirs(ctx.sys, c.clone(), home)).unwrap_or_default();
            UserDirs::new(crate::source::Principal::sam_account_name(&u.name), home, &dirs)
        }),
        Scope::Machine => None,
    };
    Vars::new(scope, computer, domain, user)
}

/// The preference variables of `scope` (see [`lgp_core::gpp::vars`]), the
/// user's XDG folders read as the user.
pub fn variables(ctx: &CseCtx, scope: Scope) -> Vars {
    ScopeVars::new(ctx, scope).vars
}

/// The preference variables of a refresh and whose rights its file
/// operations run with. Derefs to [`Vars`].
#[derive(Debug, Clone)]
pub struct ScopeVars {
    vars: Vars,
    /// User scope: whose rights file operations run with.
    creds: Option<UserCreds>,
}

impl ScopeVars {
    pub fn new(ctx: &CseCtx, scope: Scope) -> ScopeVars {
        let creds = match scope {
            Scope::User => ctx.user.map(|u: &UserInfo| UserCreds::of(ctx.sys, u)),
            Scope::Machine => None,
        };
        ScopeVars { vars: build(ctx, scope, creds.as_ref()), creds }
    }

    /// The file operations of this scope: as the user in User Configuration
    /// (an unknown user refuses them all), as root otherwise.
    pub fn fs<'a>(&self, sys: &'a Sys) -> Fs<'a> {
        match self.vars.scope() {
            Scope::User => Fs::new(sys, Some(self.creds.clone().unwrap_or(UserCreds { uid: 0, gid: 0, groups: Vec::new() }))),
            Scope::Machine => Fs::new(sys, None),
        }
    }
}

impl std::ops::Deref for ScopeVars {
    type Target = Vars;
    fn deref(&self) -> &Vars {
        &self.vars
    }
}

/// `~/.config/user-dirs.dirs`, read as the user (never as root), without
/// following a link below the home folder, at most [`MAX_USER_DIRS`] bytes,
/// within a few seconds; empty when that fails.
fn user_dirs(sys: &Sys, creds: UserCreds, home: &str) -> String {
    let mut fs = Fs::new(sys, Some(creds));
    fs.timeout = Duration::from_secs(10);
    let Ok(home) = fs.resolve(home) else { return String::new() };
    match fs.read(&format!("{home}/.config/user-dirs.dirs"), MAX_USER_DIRS) {
        Ok(Some((bytes, _))) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(None) => String::new(),
        Err(e) => {
            log::warn!("{home}/.config/user-dirs.dirs not read: {e:#}");
            String::new()
        }
    }
}

#[cfg(test)]
pub mod testing {
    //! Helpers for preference CSE tests.
    use crate::cse::testing::Harness;
    use crate::cse::GpoDir;
    use lgp_core::resolve::AppliedGpo;

    /// Adds GPO `name` with `<scope>/Preferences/<rel>` = `xml`, after the others.
    pub fn gpo(h: &mut Harness, name: &str, scope: &str, rel: &str, xml: &str) {
        let dir = h.dir.path().join(format!("gpo-{name}"));
        let file = dir.join(scope).join("Preferences").join(rel);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, xml).unwrap();
        let guid = format!("{{{}}}", name.to_ascii_uppercase());
        h.gpo_dirs.retain(|g| g.applied.name != name);
        h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "dom".into(), enforced: false, version: 1 }, dir });
    }

    /// A user for user-scope tests (home `/home/jdoe` under the fake root).
    pub fn jdoe() -> crate::cse::UserInfo {
        crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::Harness;
    use crate::cse::UserInfo;
    use lgp_core::gpp::vars::{Lookup, COMPUTER_APPLICATIONS, COMPUTER_AUTOSTART};

    fn vars(h: &Harness, scope: Scope, user: Option<&UserInfo>) -> ScopeVars {
        let ctx = CseCtx {
            sys: &h.sys,
            settings: lgp_core::defs::Settings::new(lgp_core::defs::Definitions::builtin(), &h.reg),
            state: &mut crate::state::State::default(),
            distro: &h.distro,
            cfg: Some(&h.cfg),
            directory: None,
            gpo_dirs: &[],
            user,
            target: &h.target,
            changes: Vec::new(),
            warnings: Vec::new(),
            items: Vec::new(),
            owner: "t".into(),
        };
        ScopeVars::new(&ctx, scope)
    }

    #[test]
    fn user_dirs_are_read_carefully() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let desktop = |h: &Harness| match vars(h, Scope::User, Some(&user)).lookup("DesktopDir") {
            Lookup::Value(v) => v,
            other => panic!("{other:?}"),
        };
        // Too large: not read (64 KiB at most), so the default.
        let big = format!("XDG_DESKTOP_DIR=\"$HOME/Big\"\n{}", "#".repeat(MAX_USER_DIRS as usize));
        h.put("/home/jdoe/.config/user-dirs.dirs", &big);
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // ~/.config as a link: not followed.
        std::fs::remove_dir_all(h.sys.path("/home/jdoe/.config")).unwrap();
        h.put("/elsewhere/user-dirs.dirs", "XDG_DESKTOP_DIR=\"$HOME/Linked\"\n");
        std::os::unix::fs::symlink("/elsewhere", h.sys.path("/home/jdoe/.config")).unwrap();
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // A FIFO does not block.
        std::fs::remove_file(h.sys.path("/home/jdoe/.config")).unwrap();
        std::fs::create_dir_all(h.sys.path("/home/jdoe/.config")).unwrap();
        let fifo = std::ffi::CString::new(h.sys.path("/home/jdoe/.config/user-dirs.dirs").to_string_lossy().into_owned()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert_eq!(desktop(&h), "/home/jdoe/Desktop");
        // A regular, small file is read.
        std::fs::remove_file(h.sys.path("/home/jdoe/.config/user-dirs.dirs")).unwrap();
        h.put("/home/jdoe/.config/user-dirs.dirs", "XDG_DESKTOP_DIR=\"$HOME/Bureau\"\n");
        assert_eq!(desktop(&h), "/home/jdoe/Bureau");
    }

    #[test]
    fn the_variable_map() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe@corp.example.com".into(), uid: 1500, gid: 1500, home: "/home/jdoe/".into() };
        h.put("/home/jdoe/.config/user-dirs.dirs", "# comment\nXDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\nXDG_DOCUMENTS_DIR=\"$HOMEX/x\"\n");
        let c = vars(&h, Scope::Machine, None);
        let u = vars(&h, Scope::User, Some(&user));
        let v = |vars: &ScopeVars, n: &str| match vars.lookup(n) {
            Lookup::Value(v) => Some(v),
            _ => None,
        };
        assert_eq!(v(&c, "ComputerName").as_deref(), Some("LINUX01"));
        assert_eq!(v(&c, "DOMAINNAME").as_deref(), Some("corp.example.com"));
        assert_eq!(v(&c, "ProgramData").as_deref(), Some("/var/lib"));
        assert_eq!(v(&c, "StartMenuDir").as_deref(), Some(COMPUTER_APPLICATIONS));
        assert_eq!(v(&c, "StartUpDir").as_deref(), Some(COMPUTER_AUTOSTART));
        assert_eq!(v(&u, "StartMenuDir").as_deref(), Some("/home/jdoe/.local/share/applications"));
        assert_eq!(v(&u, "ProgramsDir").as_deref(), Some("/home/jdoe/.local/share/applications"));
        assert_eq!(v(&u, "CommonProgramsDir").as_deref(), Some(COMPUTER_APPLICATIONS));
        assert_eq!(v(&u, "UserProfile").as_deref(), Some("/home/jdoe"));
        assert_eq!(v(&u, "LogonUser").as_deref(), Some("jdoe"));
        assert_eq!(v(&u, "DesktopDir").as_deref(), Some("/home/jdoe/Schreibtisch"));
        assert_eq!(v(&u, "MyDocumentsDir").as_deref(), Some("/home/jdoe/Documents"), "$HOMEX is not $HOME");
        assert_eq!(v(&u, "AppDataDir").as_deref(), Some("/home/jdoe/.config"));
        for n in ["UserProfile", "DesktopDir", "LogonUser", "AppDataDir"] {
            assert!(matches!(c.lookup(n), Lookup::NotMapped(_)), "{n} in computer scope");
        }
        for n in ["SystemDrive", "WinDir", "ProgramFiles", "CommonDesktopDir"] {
            assert!(matches!(u.lookup(n), Lookup::NotMapped(_)), "{n}");
        }
        assert_eq!(c.lookup("PATH"), Lookup::Other);
    }

    #[test]
    fn paths() {
        let h = Harness::new();
        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let c = vars(&h, Scope::Machine, None);
        let u = vars(&h, Scope::User, Some(&user));
        assert_eq!(c.path("/opt/app/app.conf"), Ok("/opt/app/app.conf".into()));
        assert_eq!(c.path(" /opt//app/./x/ "), Ok("/opt/app/x".into()));
        assert_eq!(c.path("%ProgramData%\\Acme\\app.conf"), Ok("/var/lib/Acme/app.conf".into()));
        assert_eq!(u.path("%HOMEDRIVE%%HOMEPATH%\\notes.txt"), Ok("/home/jdoe/notes.txt".into()));
        assert_eq!(u.path("%UserProfile%/x"), Ok("/home/jdoe/x".into()));
        assert_eq!(c.path("/srv/%ComputerName%"), Ok("/srv/LINUX01".into()));
        let err = |r: Result<String, String>| r.unwrap_err();
        assert!(err(c.path("C:\\ProgramData\\x")).contains("not an absolute Linux path"));
        assert!(err(c.path("%SystemDrive%\\x")).contains("%SystemDrive%"));
        assert!(err(c.path("%WinDir%\\x")).contains("no Linux counterpart"));
        assert!(err(c.path("%UserProfile%\\x")).contains("no user in Computer Configuration"));
        assert!(err(c.path("%DesktopDir%\\x")).contains("no desktop shared by all users"));
        assert!(err(c.path("%FOO%/x")).contains("%FOO%"));
        assert!(err(c.path("\\\\server\\share\\x")).contains("UNC"));
        assert!(err(c.path("/opt/../etc/passwd")).contains(".."));
        assert!(err(c.path("relative/x")).contains("absolute"));
        assert!(err(c.path("/opt/a\nb")).contains("control"));
        assert!(err(c.path("")).contains("no path"));
    }

    #[test]
    fn expansion() {
        let h = Harness::new();
        let c = vars(&h, Scope::Machine, None);
        let env = |n: &str| (n == "PATH").then(|| "/usr/bin:/bin".to_owned());
        let e = c.expand("%PATH%:/opt/%ComputerName%/bin", &env).unwrap();
        assert_eq!(e.text, "/usr/bin:/bin:/opt/LINUX01/bin");
        assert!(e.unresolved.is_empty());
        let e = c.expand("100%% sure, 50% or %UNKNOWN% %", &env).unwrap();
        assert_eq!(e.text, "100% sure, 50% or %UNKNOWN% %");
        assert_eq!(e.unresolved, vec!["UNKNOWN".to_string()]);
        assert!(c.expand("%SystemRoot%\\x", &env).is_err());
    }
}
