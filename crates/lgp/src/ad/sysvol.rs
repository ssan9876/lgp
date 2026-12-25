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

/// Where a download puts the GPO's cached copy aside while the new one takes
/// its name.
fn aside_dir(guid: &str) -> String {
    format!("{CACHE_DIR}/gpo/.{guid}.old")
}

/// The GPO whose copy put aside ([`aside_dir`]) the folder `name` is.
pub fn aside_of(name: &str) -> Option<&str> {
    name.strip_prefix('.')?.strip_suffix(".old")
}

/// The GPO's folder in the cache, put back first when lgp stopped between
/// putting the cached copy aside and moving the new one in (the folder gone,
/// the copy aside): otherwise that GPO would have no cached copy at all.
pub fn cached_dir(sys: &Sys, guid: &str) -> PathBuf {
    let dir = sys.path(gpo_cache_dir(guid));
    if plain_guid(guid) && !dir.exists() {
        let aside = sys.path(aside_dir(guid));
        if aside.is_dir() {
            match std::fs::rename(&aside, &dir) {
                Ok(()) => log::warn!("put back the cached copy of GPO {guid}, left aside by an interrupted download"),
                Err(e) => log::warn!("cannot put back the cached copy of GPO {guid} from {}: {e}", aside.display()),
            }
        }
    }
    dir
}

/// Whether `guid` is `{...}` of letters, digits and dashes: a GPO's cn comes
/// from AD, and as a folder name a `/` or `..` in it would lead out of the cache.
/// A GPO of another domain of the forest is keyed `{GUID}@DOMAIN` (a DNS name
/// of letters, digits, hyphens and inner dots; see `ad::gpo_key`).
fn plain_guid(key: &str) -> bool {
    let (guid, domain) = key.split_once('@').map_or((key, None), |(g, d)| (g, Some(d)));
    let domain_ok = domain.is_none_or(|d| {
        !d.is_empty() && d.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    });
    domain_ok
        && guid.strip_prefix('{').and_then(|g| g.strip_suffix('}')).is_some_and(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// A download that failed on the way to the domain controller (no connection,
/// or no answer in time): the next refresh may well succeed. A refused logon,
/// a denied or deleted folder, or a Kerberos failure is no such failure.
#[derive(Debug)]
struct Unreachable(String);

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreachable {}

impl<'a> Sysvol<'a> {
    /// The GPO's folder in the cache, downloaded when its copy is not of
    /// `gpo.version`. When the cached copy is kept after a failed download,
    /// why goes into `warnings` (the refresh's errors, so RSOP and
    /// `lgp result` show it).
    pub fn sync(&self, gpo: &Gpo, warnings: &mut Vec<String>) -> Result<PathBuf> {
        if !plain_guid(&gpo.guid) {
            bail!("refusing GPO {:?} ({}): its name is not a GUID, so it cannot name a folder in the GPO cache", gpo.guid, gpo.name());
        }
        let dir = cached_dir(self.sys, &gpo.guid);
        let marker = dir.join(VERSION_MARKER);
        let marked = || std::fs::read_to_string(&marker).ok().as_deref().map(str::trim) == Some(gpo.version.to_string().as_str());
        // A copy taken while SYSVOL on that domain controller was behind (or
        // ahead of) AD is not the version its marker names: it is downloaded
        // again, until SYSVOL has caught up, rather than kept for good.
        let behind = gpt_version(&dir).filter(|v| *v != gpo.version);
        let was_marked = marked();
        if !self.force && was_marked && behind.is_none() {
            return Ok(dir);
        }
        match self.download(gpo, &dir) {
            // That copy is still what the last refresh applied: SYSVOL not
            // answering does not take the refresh offline (as it did not before
            // the copy was downloaded again). Any other failure does not clear
            // by itself, so it is not hidden behind the cached copy.
            Err(e) if was_marked && !self.force && e.downcast_ref::<Unreachable>().is_some() && dir.is_dir() && marked() => {
                let why = format!("{e:#}; applying the cached copy taken while SYSVOL had version {}", behind.unwrap_or(gpo.version));
                log::warn!("{why}");
                warnings.push(why);
                Ok(dir)
            }
            r => r,
        }
    }

    fn download(&self, gpo: &Gpo, dir: &std::path::Path) -> Result<PathBuf> {
        let dir = dir.to_path_buf();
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
            let why = format!("cannot download GPO {} ({}) from SYSVOL on {}: {}", gpo.name(), gpo.guid, self.server, out.error_text());
            if unreachable(&out) {
                return Err(Unreachable(why).into());
            }
            bail!(why);
        }
        std::fs::write(tmp.join(VERSION_MARKER), gpo.version.to_string())?;
        // The old copy keeps its place until the new one has taken its name.
        let old = self.sys.path(aside_dir(&gpo.guid));
        let _ = std::fs::remove_dir_all(&old);
        let kept = std::fs::rename(&dir, &old).is_ok();
        if let Err(e) = std::fs::rename(&tmp, &dir) {
            if kept {
                let _ = std::fs::rename(&old, &dir);
            }
            return Err(e).with_context(|| format!("cannot move download into {}", dir.display()));
        }
        let _ = std::fs::remove_dir_all(&old);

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

/// Whether smbclient failed to reach the server: no TCP connection (its
/// "Connection to ... failed", before any logon), a network status, or no
/// answer before lgp's timeout.
fn unreachable(out: &crate::sys::CmdOut) -> bool {
    const NETWORK: [&str; 6] = [
        "NT_STATUS_IO_TIMEOUT",
        "NT_STATUS_HOST_UNREACHABLE",
        "NT_STATUS_NETWORK_UNREACHABLE",
        "NT_STATUS_CONNECTION_REFUSED",
        "NT_STATUS_CONNECTION_RESET",
        "NT_STATUS_CONNECTION_DISCONNECTED",
    ];
    let text = format!("{}\n{}", out.stdout, out.stderr);
    (out.code == 124 && text.contains("smbclient timed out after"))
        || NETWORK.iter().any(|s| text.contains(s))
        || text.lines().any(|l| l.contains("Connection to ") && l.contains(" failed"))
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
        assert!(sv.sync(&gpo, &mut vec![]).is_err());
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

        let dir = sv.sync(&gpo, &mut vec![]).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("Machine/Registry.pol")).unwrap(), "v4", "the SYSVOL copy is applied");
        assert_eq!(downloads(), 1);
        // SYSVOL still behind: downloaded again (no other copy to apply).
        sv.sync(&gpo, &mut vec![]).unwrap();
        assert_eq!(downloads(), 2);
        // Caught up: downloaded once more, then reused.
        *on_dc.lock().unwrap() = 5;
        let dir = sv.sync(&gpo, &mut vec![]).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("Machine/Registry.pol")).unwrap(), "v5");
        assert_eq!(downloads(), 3);
        sv.sync(&gpo, &mut vec![]).unwrap();
        assert_eq!(downloads(), 3, "a consistent copy is reused");
        // A GPO folder without a GPT.INI version is reused as before.
        std::fs::remove_file(dir.join("gpt.ini")).unwrap();
        sv.sync(&gpo, &mut vec![]).unwrap();
        assert_eq!(downloads(), 3);
    }

    /// SYSVOL serves version 4 of GPO {G}, whose AD object is version 5.
    fn sysvol_behind() -> (tempfile::TempDir, Sys, crate::sys::testing::FakeRunner, Gpo) {
        let (d, sys, fake) = crate::sys::testing::sys();
        let tmp = sys.path(format!("{CACHE_DIR}/gpo/.{{G}}.download"));
        fake.on_run("smbclient", move || {
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(tmp.join("GPT.INI"), "[General]\r\nVersion=4\r\n").unwrap();
        });
        let gpo =
            Gpo { guid: "{G}".into(), file_sys_path: r"\\corp.example.com\SysVol\corp.example.com\Policies\{G}".into(), version: 5, ..Default::default() };
        (d, sys, fake, gpo)
    }

    /// The copy taken while SYSVOL was behind is downloaded again at each
    /// refresh; when that download fails (the domain controller went away),
    /// the cached copy is applied, as before it was downloaded again, rather
    /// than the refresh going offline; why is in the refresh's errors. Without
    /// a cached copy of that version, with `--force`, or when the failure is
    /// not SYSVOL not answering (it would not clear by itself), the failure
    /// stands.
    #[test]
    fn a_failed_download_again_keeps_the_cached_copy() {
        let (_d, sys, fake, gpo) = sysvol_behind();
        let mut sv = Sysvol { sys: &sys, server: "dc02.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        let mut warnings = vec![];
        let dir = sv.sync(&gpo, &mut warnings).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        // SYSVOL not reached: no connection, a network status, lgp's timeout.
        let unreachable = [
            (1, "do_connect: Connection to dc02.corp.example.com failed (Error NT_STATUS_IO_TIMEOUT)"),
            (1, "do_connect: Connection to dc02.corp.example.com failed (Error NT_STATUS_UNSUCCESSFUL)"),
            (1, "do_connect: Connection to dc02.corp.example.com failed (Error NT_STATUS_HOST_UNREACHABLE)"),
            (1, "Connection to dc02.corp.example.com failed (Error NT_STATUS_NETWORK_UNREACHABLE)"),
            (1, "do_connect: Connection to dc02.corp.example.com failed (Error NT_STATUS_CONNECTION_REFUSED)"),
            (1, "session setup failed: NT_STATUS_CONNECTION_RESET"),
            (1, "getting file \\Machine\\Registry.pol: NT_STATUS_CONNECTION_DISCONNECTED"),
            (124, "\nsmbclient timed out after 60s"),
        ];
        for (n, (code, said)) in unreachable.into_iter().enumerate() {
            fake.respond("smbclient", code, said);
            assert_eq!(sv.sync(&gpo, &mut warnings).unwrap(), dir, "the cached copy: {said}");
            assert!(dir.join("GPT.INI").exists());
            assert_eq!(warnings.len(), n + 1, "{warnings:?}");
            assert!(
                warnings[n].contains("cannot download GPO") && warnings[n].contains("applying the cached copy taken while SYSVOL had version 4"),
                "{warnings:?}"
            );
        }
        assert_eq!(fake.cmds_of("smbclient").len(), 1 + unreachable.len(), "each was tried");
        let warned = warnings.len();
        sv.force = true;
        assert!(sv.sync(&gpo, &mut vec![]).is_err(), "--force wants a new copy");
        sv.force = false;
        assert!(sv.sync(&Gpo { version: 6, ..gpo.clone() }, &mut vec![]).is_err(), "no copy of version 6");

        // SYSVOL reached, and it refused: the logon, the folder (denied, or
        // the GPO deleted), Kerberos; or smbclient failed with nothing said.
        for (code, said) in [
            (1, "session setup failed: NT_STATUS_LOGON_FAILURE"),
            (1, "tree connect failed: NT_STATUS_ACCESS_DENIED"),
            (0, "cd \\corp.example.com\\Policies\\{G}\\: NT_STATUS_OBJECT_NAME_NOT_FOUND"),
            (1, "gensec_spnego_client_negTokenInit_step: Could not find a suitable mechtype in NEG_TOKEN_INIT\nsession setup failed: NT_STATUS_INVALID_PARAMETER"),
            (1, ""),
        ] {
            fake.respond("smbclient", code, said);
            let err = sv.sync(&gpo, &mut warnings).unwrap_err();
            assert!(format!("{err:#}").contains("cannot download GPO"), "{said}: {err:#}");
        }
        // Failures that do not clear by themselves: a path smbclient is not
        // given, and one that is no UNC path.
        for path in [r"\\corp.example.com\SysVol\corp.example.com\Policies\{G};x", r"\\corp.example.com"] {
            let err = sv.sync(&Gpo { file_sys_path: path.into(), ..gpo.clone() }, &mut warnings).unwrap_err();
            assert!(!format!("{err:#}").contains("cannot download"), "{err:#}");
        }
        assert_eq!(warnings.len(), warned, "{warnings:?}");
        fake.respond("smbclient", 1, unreachable[0].1);
        // The cached copy went while SYSVOL did not answer: nothing to apply.
        let gone = dir.clone();
        fake.on_run("smbclient", move || {
            let _ = std::fs::remove_dir_all(&gone);
        });
        assert!(sv.sync(&gpo, &mut warnings).is_err(), "the cached copy is gone");
        assert_eq!(warnings.len(), warned, "{warnings:?}");
    }

    /// lgp stopped between putting the cached copy aside and moving the new
    /// one in: the copy is put back, for the refresh online and offline,
    /// rather than the GPO having no cached copy.
    #[test]
    fn a_copy_left_aside_is_put_back() {
        let (_d, sys, fake, gpo) = sysvol_behind();
        let gpo = Gpo { version: 4, ..gpo };
        let sv = Sysvol { sys: &sys, server: "dc02.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        let dir = sv.sync(&gpo, &mut vec![]).unwrap();
        let aside = sys.path(aside_dir(&gpo.guid));
        for _ in 0..2 {
            std::fs::rename(&dir, &aside).unwrap();
            // SYSVOL refuses: a download would fail.
            fake.respond("smbclient", 1, "session setup failed: NT_STATUS_LOGON_FAILURE");
            assert_eq!(sv.sync(&gpo, &mut vec![]).unwrap(), dir);
            assert!(dir.join("GPT.INI").exists() && !aside.exists());
            assert_eq!(fake.cmds_of("smbclient").len(), 1, "the copy put back is of the version: not downloaded");
            // Offline: the engine's cached copy.
            std::fs::rename(&dir, &aside).unwrap();
            assert_eq!(cached_dir(&sys, &gpo.guid), dir);
            assert!(dir.join(VERSION_MARKER).exists() && !aside.exists());
        }
        // A folder in its place is kept; nothing named outside the cache is moved.
        std::fs::create_dir_all(&aside).unwrap();
        assert_eq!(cached_dir(&sys, &gpo.guid), dir);
        assert!(aside.exists() && dir.join("GPT.INI").exists());
        for made in ["{X}", ".{X}", "../x.old"] {
            std::fs::create_dir_all(sys.path(format!("{CACHE_DIR}/gpo/{made}"))).unwrap();
        }
        assert_eq!(cached_dir(&sys, "{X}/../../x"), sys.path(gpo_cache_dir("{X}/../../x")));
        assert!(sys.path(format!("{CACHE_DIR}/x.old")).is_dir() && !sys.path(format!("{CACHE_DIR}/x")).exists());
    }

    /// A download that cannot take the cached copy's name leaves that copy in
    /// place (and the failure stands).
    #[test]
    fn a_failed_move_keeps_the_old_copy() {
        let (_d, sys, _fake, gpo) = sysvol_behind();
        let sv = Sysvol { sys: &sys, server: "dc02.corp.example.com".into(), ccache: "FILE:/tmp/cc".into(), timeout_secs: 5, force: false };
        let dir = sv.sync(&gpo, &mut vec![]).unwrap();
        // The old copy cannot be put aside (a file has its name), so the new
        // one cannot take the cached copy's place.
        std::fs::write(sys.path(format!("{CACHE_DIR}/gpo/.{{G}}.old")), "").unwrap();
        let err = sv.sync(&gpo, &mut vec![]).unwrap_err();
        assert!(format!("{err:#}").contains("cannot move download"), "{err:#}");
        assert_eq!(std::fs::read_to_string(dir.join(VERSION_MARKER)).unwrap(), "5", "the old copy is in place");
        assert!(dir.join("GPT.INI").exists());
    }

    /// A GPO of another domain is cached under `{GUID}@DOMAIN`, beside the own
    /// domain's GPO of the same GUID; nothing else that is not a GUID passes.
    #[test]
    fn a_gpo_of_another_domain_has_its_own_cache_folder() {
        for ok in ["{31B2F340-016D-11D2-945F-00C04FB984F9}", "{G}@LGPMULTI.TEST", "{G}@CHILD.LGPMULTI-1.TEST"] {
            assert!(plain_guid(ok), "{ok}");
        }
        for bad in ["{G}@", "{G}@../x", "{G}@a..b", "{G}@-x.test", "{G}@a/b", "{G}@a b", "G@X.TEST", "{G}@X.TEST@Y"] {
            assert!(!plain_guid(bad), "{bad}");
        }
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
            let err = format!("{:#}", sv.sync(&gpo, &mut vec![]).unwrap_err());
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
