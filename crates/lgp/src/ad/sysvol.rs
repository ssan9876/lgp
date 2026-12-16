//! Downloads GPO folders from SYSVOL with `smbclient` (Kerberos), caching each
//! GPO by version number the way Windows only re-processes changed GPOs.

use crate::config::CACHE_DIR;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use lgp_core::gpo::Gpo;
use lgp_core::inifile::Ini;
use std::path::PathBuf;

const VERSION_MARKER: &str = ".lgp-version";

/// smbclient options for every download: Kerberos only (no NTLM or guest
/// fallback) and SMB signing required (Samba 4.15 and later).
pub const SMB_SECURITY: [&str; 2] = ["--use-kerberos=required", "--option=client signing=required"];

pub struct Sysvol<'a> {
    pub sys: &'a Sys,
    pub server: String,
    pub ccache: String,
    pub timeout_secs: u64,
    /// Ignore the cache and download again (`lgp update --force`).
    pub force: bool,
}

/// Splits `\\server\share\rest\of\path` into (share, rest).
pub fn parse_unc(path: &str) -> Result<(String, String)> {
    let trimmed = path.trim().trim_start_matches(['\\', '/']);
    let mut parts = trimmed.split(['\\', '/']).filter(|p| !p.is_empty());
    let _server = parts.next().context("empty UNC path")?;
    let share = parts.next().with_context(|| format!("no share in UNC path {path}"))?.to_owned();
    let rest = parts.collect::<Vec<_>>().join("\\");
    Ok((share, rest))
}

pub fn gpo_cache_dir(guid: &str) -> String {
    format!("{CACHE_DIR}/gpo/{guid}")
}

/// Whether `guid` is `{...}` of letters, digits and dashes: a GPO's cn comes
/// from AD, and as a folder name a `/` or `..` in it would lead out of the cache.
fn plain_guid(guid: &str) -> bool {
    guid.strip_prefix('{').and_then(|g| g.strip_suffix('}')).is_some_and(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

impl<'a> Sysvol<'a> {
    pub fn sync(&self, gpo: &Gpo) -> Result<PathBuf> {
        if !plain_guid(&gpo.guid) {
            bail!("refusing GPO {:?} ({}): its name is not a GUID, so it cannot name a folder in the GPO cache", gpo.guid, gpo.name());
        }
        let logical = gpo_cache_dir(&gpo.guid);
        let dir = self.sys.path(&logical);
        let marker = dir.join(VERSION_MARKER);
        // A copy taken while SYSVOL on that domain controller was behind (or
        // ahead of) AD is not the version its marker names: it is downloaded
        // again, until SYSVOL has caught up, rather than kept for good.
        if !self.force
            && std::fs::read_to_string(&marker).ok().as_deref().map(str::trim) == Some(gpo.version.to_string().as_str())
            && gpt_version(&dir).is_none_or(|v| v == gpo.version)
        {
            return Ok(dir);
        }
        let (share, rel) = parse_unc(&gpo.file_sys_path)?;
        let tmp = self.sys.path(format!("{CACHE_DIR}/gpo/.{}.download", gpo.guid));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).with_context(|| format!("cannot create {}", tmp.display()))?;
        for c in [&rel, &tmp.display().to_string()] {
            if c.contains('"') || c.contains(';') {
                bail!("refusing unusual path {c:?}");
            }
        }
        let script = format!("prompt OFF; recurse ON; lcd \"{}\"; cd \"{}\"; mget *", tmp.display(), rel);
        let out = self.sys.query(
            Cmd::new("smbclient")
                .arg(format!("//{}/{}", self.server, share))
                .args(SMB_SECURITY)
                .args(["-t", &self.timeout_secs.to_string(), "-c", &script])
                .env("KRB5CCNAME", &self.ccache)
                .timeout_secs(self.timeout_secs * 6 + 30),
        )?;
        if !out.ok() || out.stdout.contains("NT_STATUS_") || out.stderr.contains("NT_STATUS_") {
            let _ = std::fs::remove_dir_all(&tmp);
            bail!("cannot download GPO {} ({}) from SYSVOL on {}: {}", gpo.name(), gpo.guid, self.server, out.error_text());
        }
        std::fs::write(tmp.join(VERSION_MARKER), gpo.version.to_string())?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(&tmp, &dir).with_context(|| format!("cannot move download into {}", dir.display()))?;

        // GPT.INI holds the version SYSVOL has; a mismatch means replication
        // between domain controllers has not finished yet. As Windows does
        // (since Server 2003), the copy is applied all the same; the next
        // refresh downloads it again.
        if let Some(sv) = gpt_version(&dir) {
            if sv != gpo.version {
                log::warn!(
                    "GPO {} is version {} in AD but {} in SYSVOL on {}: replication in progress; applying the SYSVOL copy, downloaded again at the next refresh",
                    gpo.name(),
                    gpo.version,
                    sv,
                    self.server
                );
            }
        }
        Ok(dir)
    }
}

/// The version in a GPO folder's GPT.INI (`[General] Version`); `None` when
/// there is no GPT.INI or it names none.
fn gpt_version(dir: &std::path::Path) -> Option<u32> {
    let ini = Ini::from_bytes(&std::fs::read(find_case_insensitive(dir, "GPT.INI")?).ok()?);
    ini.get("General", "Version").and_then(|s| s.trim().parse::<u32>().ok())
}

/// SYSVOL is case-insensitive; a Linux copy is not. Finds `rel` (e.g.
/// `Machine/Registry.pol`) under `base` ignoring case.
pub fn find_case_insensitive(base: &std::path::Path, rel: &str) -> Option<PathBuf> {
    let mut cur = base.to_path_buf();
    for part in rel.split(['/', '\\']).filter(|p| !p.is_empty()) {
        let exact = cur.join(part);
        if exact.exists() {
            cur = exact;
            continue;
        }
        let found = std::fs::read_dir(&cur).ok()?.filter_map(|e| e.ok()).find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(part))?;
        cur = found.path();
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unc_paths() {
        let (s, r) = parse_unc(r"\\corp.example.com\SysVol\corp.example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}").unwrap();
        assert_eq!(s, "SysVol");
        assert_eq!(r, r"corp.example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}");
        assert!(parse_unc(r"\\server").is_err());
    }

    #[test]
    fn downloads_require_kerberos_and_signing_without_fallback() {
        let (_d, sys, fake) = crate::sys::testing::sys();
        // An old smbclient (or a refused session) fails: lgp does not retry with -k (NTLM or guest).
        fake.respond("smbclient", 1, "");
        let gpo =
            Gpo { guid: "{G}".into(), file_sys_path: r"\\corp.example.com\SysVol\corp.example.com\Policies\{G}".into(), version: 3, ..Default::default() };
        let sv = Sysvol { sys: &sys, server: "dc01.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        assert!(sv.sync(&gpo).is_err());
        let cmds = fake.commands();
        assert_eq!(cmds.len(), 1, "{cmds:?}");
        assert!(cmds[0].starts_with("smbclient //dc01.corp.example.com/SysVol --use-kerberos=required --option=client signing=required -t 5 "), "{}", cmds[0]);
    }

    /// docs/LAB.md "Several domain controllers", row 2: the domain controller's
    /// AD had version 5 while its SYSVOL still had 4. That copy is applied (as
    /// Windows does), but not kept as version 5: once SYSVOL has caught up, the
    /// next refresh downloads it again; a consistent copy is then reused.
    #[test]
    fn a_copy_taken_while_sysvol_was_behind_is_downloaded_again() {
        use std::sync::{Arc, Mutex};
        let (_d, sys, fake) = crate::sys::testing::sys();
        let on_dc = Arc::new(Mutex::new(4u32));
        let (tmp, served) = (sys.path(format!("{CACHE_DIR}/gpo/.{{G}}.download")), on_dc.clone());
        fake.on_run("smbclient", move || {
            std::fs::create_dir_all(tmp.join("Machine")).unwrap();
            std::fs::write(tmp.join("gpt.ini"), format!("[General]\r\nVersion={}\r\n", served.lock().unwrap())).unwrap();
            std::fs::write(tmp.join("Machine/Registry.pol"), format!("v{}", served.lock().unwrap())).unwrap();
        });
        let gpo =
            Gpo { guid: "{G}".into(), file_sys_path: r"\\corp.example.com\SysVol\corp.example.com\Policies\{G}".into(), version: 5, ..Default::default() };
        let sv = Sysvol { sys: &sys, server: "dc02.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        let downloads = || fake.cmds_of("smbclient").len();

        let dir = sv.sync(&gpo).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("Machine/Registry.pol")).unwrap(), "v4", "the SYSVOL copy is applied");
        assert_eq!(downloads(), 1);
        // SYSVOL still behind: downloaded again (no other copy to apply).
        sv.sync(&gpo).unwrap();
        assert_eq!(downloads(), 2);
        // Caught up: downloaded once more, then reused.
        *on_dc.lock().unwrap() = 5;
        let dir = sv.sync(&gpo).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("Machine/Registry.pol")).unwrap(), "v5");
        assert_eq!(downloads(), 3);
        sv.sync(&gpo).unwrap();
        assert_eq!(downloads(), 3, "a consistent copy is reused");
        // A GPO folder without a GPT.INI version is reused as before.
        std::fs::remove_file(dir.join("gpt.ini")).unwrap();
        sv.sync(&gpo).unwrap();
        assert_eq!(downloads(), 3);
    }

    /// harden-root-writes AC2: the GPO's cn (from AD) named the cache folder as
    /// it was: `{X}/../../../../escape/{Y}` made, filled and renamed folders
    /// outside /var/cache/lgp/gpo as root.
    #[test]
    fn a_gpo_whose_cn_is_not_a_guid_writes_nothing() {
        let (d, sys, fake) = crate::sys::testing::sys();
        std::fs::create_dir_all(sys.path(format!("{CACHE_DIR}/gpo/{{X}}"))).unwrap();
        std::fs::create_dir_all(sys.path(format!("{CACHE_DIR}/gpo/.{{X}}"))).unwrap();
        fake.respond("smbclient", 0, "");
        let sv = Sysvol { sys: &sys, server: "dc01.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        for guid in ["{X}/../../../../escape/{Y}", "{X}/../{Y}", "{..}", "{}", "X", "{A B}"] {
            let gpo =
                Gpo { guid: guid.into(), file_sys_path: r"\\corp.example.com\SysVol\corp.example.com\Policies\{X}".into(), version: 3, ..Default::default() };
            let err = format!("{:#}", sv.sync(&gpo).unwrap_err());
            assert!(err.contains("its name is not a GUID"), "{guid}: {err}");
        }
        assert!(fake.commands().is_empty(), "{:?}", fake.commands());
        assert!(!sys.path("/var/escape").exists() && !d.path().join("escape").exists());
        let mut cache: Vec<String> =
            std::fs::read_dir(sys.path(format!("{CACHE_DIR}/gpo"))).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        cache.sort();
        assert_eq!(cache, [".{X}", "{X}"]);
        for guid in ["{31B2F340-016D-11D2-945F-00C04FB984F9}", "{G}"] {
            assert!(plain_guid(guid), "{guid}");
        }
    }

    #[test]
    fn case_insensitive_lookup() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("MACHINE/scripts")).unwrap();
        std::fs::write(d.path().join("MACHINE/scripts/Scripts.ini"), b"x").unwrap();
        assert!(find_case_insensitive(d.path(), "Machine/Scripts/scripts.ini").is_some());
        assert!(find_case_insensitive(d.path(), "User/Registry.pol").is_none());
    }
}
