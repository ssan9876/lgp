//! Scripts: the native GPMC Scripts extension, for Linux.
//!
//! Admins add scripts exactly as for Windows (Computer Configuration, Policies,
//! Windows Settings, Scripts, Startup/Shutdown; User Configuration ...
//! Logon/Logoff; "Show Files" copies them into the GPO). GPMC records them in
//! `<GPO>\Machine\Scripts\scripts.ini` / `<GPO>\User\Scripts\scripts.ini`.
//! Entries that are Linux scripts (`.sh`, `.bash`, `.py`, `.pl`, or a file
//! starting with `#!`) run on Linux; Windows ones (`.bat`, `.ps1`, ...) are
//! skipped, so one GPO can serve both.
//!
//! At refresh time the scripts are copied out of the SYSVOL cache into lgp's
//! state folder ([`crate::state_paths::machine_scripts`],
//! [`crate::state_paths::user_scripts`]) with a manifest; `lgp scripts <phase>`
//! runs them at boot, shutdown, logon and logoff.

use super::{Cse, CseCtx, GpoDir, Outcome, SlowLink};
use crate::ad::sysvol::find_case_insensitive;
use crate::state::DesiredFile;
use crate::state_paths::{machine_scripts, user_scripts, ScriptsDir};
use crate::sys::{Cmd, Sys};
use anyhow::{Context, Result};
use lgp_core::gpo::Scope;
use lgp_core::inifile::{scripts_in, Ini};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LINUX_EXTENSIONS: &[&str] = &["sh", "bash", "py", "pl"];

/// Windows' Scripts extension (GroupPolicy.admx `CSE_Scripts`), for all four phases.
pub const SCRIPTS_CSE: &str = "{42B5FAAE-6536-11d2-AE5A-0000F87571E3}";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// phase ("startup", "shutdown", "logon", "logoff") -> scripts in run order.
    pub phases: BTreeMap<String, Vec<ScriptItem>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptItem {
    pub path: String,
    pub parameters: String,
    pub gpo: String,
    pub shebang: bool,
}

fn is_linux_script(name: &str, content: &[u8]) -> bool {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    content.starts_with(b"#!") || ext.is_some_and(|e| LINUX_EXTENSIONS.contains(&e.as_str()))
}

/// Collects the Linux scripts for `phases` from the applied GPOs (in GPO
/// order) and returns the files to install plus the manifest.
fn collect(gpo_dirs: &[GpoDir], scope: Scope, phases: &[&str], dest: &ScriptsDir, warnings: &mut Vec<String>) -> (Vec<DesiredFile>, Manifest) {
    let mut files = Vec::new();
    let mut manifest = Manifest::default();
    let mut n = 0;
    for gd in gpo_dirs {
        let Some(ini_path) = find_case_insensitive(&gd.dir, &format!("{}/Scripts/scripts.ini", scope.folder())) else { continue };
        let Ok(bytes) = std::fs::read(&ini_path) else { continue };
        let ini = Ini::from_bytes(&bytes);
        for phase in phases {
            for entry in scripts_in(&ini, phase) {
                let cmd = entry.cmd_line.trim();
                if cmd.starts_with("\\\\") || cmd.contains(":\\") {
                    if is_linux_script(cmd, b"") {
                        warnings.push(format!("{}: {cmd}: only scripts stored in the GPO are supported", gd.applied.name));
                    }
                    continue;
                }
                let rel = format!("{}/Scripts/{phase}/{}", scope.folder(), cmd.replace('\\', "/"));
                let Some(src) = find_case_insensitive(&gd.dir, &rel) else {
                    if is_linux_script(cmd, b"") {
                        warnings.push(format!("{}: script {cmd} is listed but missing from the GPO", gd.applied.name));
                    }
                    continue;
                };
                let Ok(content) = std::fs::read(&src) else { continue };
                if !is_linux_script(cmd, &content) {
                    continue;
                }
                // Scripts edited on Windows often have CRLF line endings, which break `#!/bin/bash\r`.
                let content: Vec<u8> = String::from_utf8_lossy(&content).replace("\r\n", "\n").into_bytes();
                n += 1;
                let base = cmd.rsplit(['\\', '/']).next().unwrap_or(cmd);
                let path = match dest.script_file(phase, n, base) {
                    Ok(p) => p,
                    Err(e) => {
                        warnings.push(format!("{}: script {cmd}: {e}", gd.applied.name));
                        continue;
                    }
                };
                manifest.phases.entry(phase.to_string()).or_default().push(ScriptItem {
                    path: path.clone(),
                    parameters: entry.parameters.clone(),
                    gpo: gd.applied.name.clone(),
                    shebang: content.starts_with(b"#!"),
                });
                files.push(DesiredFile::new(path, content, 0o755));
            }
        }
    }
    if !manifest.phases.is_empty() {
        files.push(DesiredFile::new(dest.manifest_file(), serde_json::to_vec_pretty(&manifest).unwrap_or_default(), 0o644));
    }
    (files, manifest)
}

/// Removes the phase folders that sync_files left empty when their last
/// script went, then the script folder if nothing else is in it.
fn prune(sys: &Sys, dest: &ScriptsDir, phases: &[&str]) {
    if !sys.dry_run {
        dest.remove_empty(sys, phases);
    }
}

pub struct MachineScripts;

impl Cse for MachineScripts {
    fn id(&self) -> &'static str {
        "scripts"
    }
    fn name(&self) -> &'static str {
        "Scripts (Startup/Shutdown)"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn slow_link(&self) -> SlowLink {
        SlowLink::Skip(SCRIPTS_CSE)
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let phases = ["Startup", "Shutdown"];
        let dest = machine_scripts();
        let (files, _) = collect(ctx.gpo_dirs, Scope::Machine, &phases, &dest, &mut ctx.warnings);
        ctx.sync_files(&files)?;
        prune(ctx.sys, &dest, &phases);
        Ok(Outcome::Applied)
    }
}

pub struct UserScripts;

impl Cse for UserScripts {
    fn id(&self) -> &'static str {
        "user-scripts"
    }
    fn name(&self) -> &'static str {
        "Scripts (Logon/Logoff)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    /// A skipped refresh keeps the logon scripts the last one queued.
    fn slow_link(&self) -> SlowLink {
        SlowLink::Skip(SCRIPTS_CSE)
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let Some(user) = ctx.user else {
            return Ok(Outcome::NotApplicable("no user".into()));
        };
        let dest = match user_scripts(&user.name) {
            Ok(d) => d,
            Err(e) => {
                // A name that is no folder name (issue #175): no scripts, and
                // any an earlier lgp wrote for it go.
                ctx.warnings.push(format!("{e:#}"));
                ctx.sync_files(&[])?;
                return Ok(Outcome::Applied);
            }
        };
        let phases = ["Logon", "Logoff"];
        let (files, _) = collect(ctx.gpo_dirs, Scope::User, &phases, &dest, &mut ctx.warnings);
        ctx.sync_files(&files)?;
        prune(ctx.sys, &dest, &phases);
        Ok(Outcome::Applied)
    }
}

pub fn load_manifest(sys: &Sys, dir: &ScriptsDir) -> Result<Manifest> {
    match sys.read_opt(dir.manifest_file())? {
        None => Ok(Manifest::default()),
        Some(b) => serde_json::from_slice(&b).context("corrupt scripts manifest"),
    }
}

/// Runs the scripts of one phase, in order. Machine scripts run as root;
/// `as_user` runs them as that user (logon/logoff). Errors are logged and
/// do not stop later scripts, as on Windows.
pub fn run_phase(sys: &Sys, dir: &ScriptsDir, phase: &str, as_user: Option<&str>, timeout_secs: u64) -> Result<usize> {
    let manifest = load_manifest(sys, dir)?;
    let items = manifest.phases.get(phase).cloned().unwrap_or_default();
    let mut failures = 0;
    for item in &items {
        let real = sys.path(&item.path).display().to_string();
        let mut argv: Vec<String> = if item.shebang { vec![real.clone()] } else { vec!["/bin/sh".into(), real.clone()] };
        argv.extend(item.parameters.split_whitespace().map(str::to_owned));
        let cmd = match as_user {
            Some(u) => Cmd::new("runuser").args(["-u", u, "--"]).args(argv),
            None => Cmd::new(argv[0].clone()).args(argv[1..].to_vec()),
        };
        log::info!("{phase} script from GPO {:?}: {}", item.gpo, cmd.display());
        let out = sys.exec(cmd.timeout_secs(timeout_secs))?;
        for line in out.stdout.lines().chain(out.stderr.lines()) {
            log::info!("  {line}");
        }
        if !out.ok() {
            failures += 1;
            log::warn!("{phase} script {} exited with {}", item.path, out.code);
        }
    }
    if failures > 0 {
        log::warn!("{failures} of {} {phase} script(s) failed", items.len());
    }
    Ok(items.len())
}

/// Runs `user`'s scripts of one phase as that user ([`run_phase`]). A user
/// whose name is no folder name ([`user_scripts`] refuses it, issue #175) has
/// none: a warning names the user and none run.
pub fn run_user_phase(sys: &Sys, user: &str, phase: &str, timeout_secs: u64) -> Result<usize> {
    match user_scripts(user) {
        Ok(dir) => run_phase(sys, &dir, phase, Some(user), timeout_secs),
        Err(e) => {
            log::warn!("{e:#}");
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::Harness;
    use crate::cse::UserInfo;
    use lgp_core::resolve::AppliedGpo;

    fn gpo_with_scripts(h: &mut Harness, folder: &str, ini: &str, files: &[(&str, &str)]) {
        let dir = h.dir.path().join("gpo1");
        let sdir = dir.join(folder).join("Scripts");
        std::fs::create_dir_all(&sdir).unwrap();
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(ini.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(sdir.join("scripts.ini"), bytes).unwrap();
        for (rel, content) in files {
            let p = sdir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }
        h.gpo_dirs
            .push(GpoDir { applied: AppliedGpo { guid: "{G1}".into(), name: "Linux Baseline".into(), som: "dom".into(), enforced: false, version: 1 }, dir });
    }

    #[test]
    fn machine_scripts_from_native_scripts_ini() {
        let mut h = Harness::new();
        gpo_with_scripts(
            &mut h,
            "Machine",
            "[Startup]\r\n0CmdLine=setup.sh\r\n0Parameters=--quiet\r\n1CmdLine=windows.bat\r\n1Parameters=\r\n2CmdLine=noext\r\n2Parameters=\r\n3CmdLine=missing.sh\r\n3Parameters=\r\n[Shutdown]\r\n0CmdLine=bye.sh\r\n0Parameters=\r\n",
            &[("Startup/setup.sh", "#!/bin/bash\r\necho hi\r\n"), ("Startup/windows.bat", "@echo off"), ("Startup/noext", "#!/usr/bin/env python3\nprint(1)\n"), ("Shutdown/bye.sh", "echo bye\n")],
        );
        let r = h.run(&MachineScripts);
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        let m = load_manifest(&h.sys, &machine_scripts()).unwrap();
        let startup = &m.phases["Startup"];
        assert_eq!(startup.len(), 2);
        assert_eq!(startup[0].parameters, "--quiet");
        assert!(startup[0].shebang);
        assert_eq!(h.file(&startup[0].path).unwrap(), "#!/bin/bash\necho hi\n");
        assert!(!m.phases["Shutdown"][0].shebang);

        run_phase(&h.sys, &machine_scripts(), "Startup", None, 60).unwrap();
        assert!(h.fake.commands().iter().any(|c| c.ends_with("001-setup.sh --quiet")));
        run_phase(&h.sys, &machine_scripts(), "Shutdown", None, 60).unwrap();
        assert!(h.fake.commands().iter().any(|c| c.starts_with("/bin/sh ") && c.ends_with("bye.sh")));

        h.gpo_dirs.clear();
        h.run(&MachineScripts);
        assert!(load_manifest(&h.sys, &machine_scripts()).unwrap().phases.is_empty());
        assert!(!h.sys.exists("/var/lib/lgp/scripts/machine"), "empty script folders are removed");
    }

    /// iface-state-version AC4: the manifest is a cache of the GPOs' scripts: a
    /// damaged one stops only `lgp scripts`, and the next refresh writes it again.
    #[test]
    fn state_version_ac4_a_damaged_manifest_is_rebuilt() {
        let mut h = Harness::new();
        gpo_with_scripts(&mut h, "Machine", "[Startup]\r\n0CmdLine=setup.sh\r\n0Parameters=\r\n", &[("Startup/setup.sh", "#!/bin/sh\ntrue\n")]);
        h.run(&MachineScripts);
        let manifest = machine_scripts().manifest_file();
        std::fs::write(h.sys.path(&manifest), b"{\"phases\": ").unwrap();
        assert!(run_phase(&h.sys, &machine_scripts(), "Startup", None, 60).is_err());
        let r = h.run(&MachineScripts);
        assert_eq!(r.status, crate::cse::CseStatus::Ok, "{r:?}");
        assert_eq!(load_manifest(&h.sys, &machine_scripts()).unwrap().phases["Startup"].len(), 1);
        assert_eq!(run_phase(&h.sys, &machine_scripts(), "Startup", None, 60).unwrap(), 1);
    }

    #[test]
    fn user_scripts_run_as_the_user() {
        let mut h = Harness::new();
        gpo_with_scripts(&mut h, "User", "[Logon]\r\n0CmdLine=map.sh\r\n0Parameters=\r\n", &[("Logon/map.sh", "#!/bin/sh\ntrue\n")]);
        let u = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        h.run_with(&UserScripts, None, Some(&u));
        run_user_phase(&h.sys, "jdoe", "Logon", 60).unwrap();
        assert!(h.fake.commands().iter().any(|c| c.starts_with("runuser -u jdoe -- ") && c.ends_with("001-map.sh")));
    }

    /// Every file under `dir` on `h`, as paths relative to the fake root.
    fn files_under(h: &Harness, dir: &str) -> Vec<String> {
        fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                out.push(format!("/{}", p.strip_prefix(base).unwrap().display()));
                if p.is_dir() {
                    walk(base, &p, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&h.sys.path("/"), &h.sys.path(dir), &mut out);
        out.sort();
        out
    }

    /// REV-state-paths-1 AC3: a user named `..` or `.` gets no user scripts and
    /// a warning that names the user: nothing is written under
    /// /var/lib/lgp/scripts (an earlier lgp wrote `scripts/user/..`, which is
    /// `scripts/` itself), and `lgp scripts logon` runs none.
    #[test]
    fn user_scripts_for_a_user_named_dot_dot_are_refused_with_a_warning() {
        for name in ["..", "."] {
            let mut h = Harness::new();
            gpo_with_scripts(&mut h, "User", "[Logon]\r\n0CmdLine=map.sh\r\n0Parameters=\r\n", &[("Logon/map.sh", "#!/bin/sh\ntrue\n")]);
            let u = UserInfo { name: name.into(), uid: 1500, gid: 1500, home: "/home/x".into() };
            let r = h.run_with(&UserScripts, None, Some(&u));
            assert_eq!(r.status, crate::cse::CseStatus::Ok, "{r:?}");
            assert!(r.warnings.iter().any(|w| w.contains("no user scripts") && w.contains(&format!("{name:?}"))), "{:?}", r.warnings);
            assert_eq!(files_under(&h, "/var/lib/lgp/scripts"), Vec::<String>::new());
            assert_eq!(run_user_phase(&h.sys, name, "Logon", 60).unwrap(), 0);
            assert!(!h.fake.commands().iter().any(|c| c.contains("runuser")), "{:?}", h.fake.commands());
        }
        // A user with a plain name next to it still gets its folder, and only it.
        let mut h = Harness::new();
        gpo_with_scripts(&mut h, "User", "[Logon]\r\n0CmdLine=map.sh\r\n0Parameters=\r\n", &[("Logon/map.sh", "#!/bin/sh\ntrue\n")]);
        let u = UserInfo { name: "...".into(), uid: 1500, gid: 1500, home: "/home/x".into() };
        h.run_with(&UserScripts, None, Some(&u));
        let written = files_under(&h, "/var/lib/lgp/scripts");
        let dir = "/var/lib/lgp/scripts/user/...";
        assert!(written.contains(&format!("{dir}/Logon/001-map.sh")), "{written:?}");
        assert!(written.iter().all(|p| dir.starts_with(p.as_str()) || p.starts_with(&format!("{dir}/"))), "{written:?}");
    }

    /// REV-state-paths-1 AC3: the scripts an earlier lgp wrote for a user whose
    /// name is now refused (`scripts/user/..`, which is `scripts/`) are
    /// released at that user's next refresh, not kept managed forever.
    #[test]
    fn user_scripts_an_earlier_lgp_wrote_for_a_refused_name_are_released() {
        let mut h = Harness::new();
        gpo_with_scripts(&mut h, "User", "[Logon]\r\n0CmdLine=map.sh\r\n0Parameters=\r\n", &[("Logon/map.sh", "#!/bin/sh\ntrue\n")]);
        let owner = "user-scripts:..";
        // What lgp before #175 wrote for the user `..`, as it named the files.
        let earlier = ["/var/lib/lgp/scripts/user/../Logon/001-map.sh", "/var/lib/lgp/scripts/user/../manifest.json"];
        let files: Vec<DesiredFile> = earlier.iter().map(|p| DesiredFile::new(p.to_string(), b"#!/bin/sh\ntrue\n".to_vec(), 0o755)).collect();
        crate::state::sync_files(&h.sys, &mut h.state, owner, &files, &mut Vec::new(), None).unwrap();
        assert!(h.sys.exists("/var/lib/lgp/scripts/Logon/001-map.sh") && h.state.owned_by(owner).len() == 2);
        let u = UserInfo { name: "..".into(), uid: 1500, gid: 1500, home: "/home/x".into() };
        let r = h.run_owned(&UserScripts, Some(&u), owner);
        assert_eq!(r.status, crate::cse::CseStatus::Ok, "{r:?}");
        assert!(h.state.owned_by(owner).is_empty(), "{:?}", h.state.owned_by(owner));
        for p in earlier {
            assert!(!h.sys.exists(p), "{p} is still there");
        }
    }
}
