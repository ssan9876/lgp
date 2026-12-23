//! Folders preferences (Preferences > Windows Settings > Folders):
//! `<Machine|User>/Preferences/Folders/Folders.xml`. CSE
//! `{6232C319-91AC-4931-9385-E70C2B099F0E}`, GPMC tool extension
//! `{3EC4E9D3-714D-471F-88DC-4DD4471AAB47}`.
//!
//! `path` is accepted only when, after variable expansion ([`super::vars`]), it
//! is an absolute Linux path; the path rules of [`super::fsops`] apply.
//!
//! * **Create** makes the folder (and missing parents, mode 0755) when it is
//!   not there; **Update** also sets the attributes of an existing one.
//!   "Read-only" removes every write bit; "Archive" and "Hidden" are ignored.
//! * **Delete** follows the item's options: "Delete all files in the
//!   folder(s)", "Recursively delete all subfolders (if emptied)", "Delete this
//!   folder (if emptied)", "Allow deletion of read-only files/folders" and
//!   "Ignore errors for files/folders that cannot be deleted". Links are
//!   deleted as files, never followed; protected paths inside are kept (and so
//!   are the folders holding them); a folder directly in `/` (or `/`) is never
//!   deleted from. **Replace** deletes the same way, then creates.
//! * **Removing the item** ("Remove this item when it is no longer applied")
//!   deletes the folders it created, if they are empty, and restores a mode it
//!   changed. What Delete and Replace deleted is not brought back.
//!
//! In User Configuration every operation runs as the user.

use super::fsops::{may_have_changed, refused, remove_made_dirs, skip_refusals, DeleteOptions, Fs, Kind, MadeDir};
use super::vars::ScopeVars;
use super::{process, Handler, PrefItem};
use crate::cse::{Cse, CseCtx, Outcome};
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use lgp_core::gpp::{Action, Item};
use serde::{Deserialize, Serialize};

pub const FILE: &str = "Folders/Folders.xml";

/// What a Folder item changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRecord {
    /// The item's path, expanded.
    #[serde(default)]
    pub path: String,
    /// Folders it created, in the order made (a folder made again by a later
    /// refresh keeps its first place); removal goes deepest first.
    #[serde(default)]
    pub created: Vec<String>,
    /// The folder whose mode it changed, and the mode before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moded: Option<(String, u32)>,
}

struct FoldersHandler {
    vars: ScopeVars,
}

impl FoldersHandler {
    fn path(&self, item: &Item) -> Result<String, String> {
        self.vars.path(item.prop("path")).map_err(|why| format!("path: {why}; skipped"))
    }

    fn create(&self, ctx: &mut CseCtx, fs: &Fs, path: &str, item: &Item, record: &mut FolderRecord) -> Result<Option<String>> {
        let track = item.remove_policy;
        let ro = item.prop_bool("readOnly");
        let resolved = fs.resolve(path)?;
        if let Some(why) = refused(&resolved, false) {
            return Ok(Some(why));
        }
        match fs.meta(&resolved)? {
            None => {
                let mut made = Vec::new();
                let r = fs.mkdirs(&resolved, 0o755, &mut made);
                // Recorded whatever the outcome, and before the mode is set: removing the item deletes them.
                if track {
                    record.created.extend(made.into_iter().filter(|c| !record.created.contains(c)).collect::<Vec<_>>());
                }
                r?;
                ctx.changes.push(format!("created {resolved}"));
                if ro {
                    fs.chmod(&resolved, 0o555)?;
                }
            }
            Some(m) if m.kind == Kind::Dir => {
                if item.action == Action::Create {
                    return Ok(None);
                }
                let mode = if ro {
                    m.mode & !0o222
                } else if m.read_only() {
                    m.mode | 0o200
                } else {
                    m.mode
                };
                if mode != m.mode {
                    let recorded = track && record.moded.is_none() && !record.created.contains(&resolved);
                    if recorded {
                        record.moded = Some((resolved.clone(), m.mode));
                    }
                    if let Err(e) = fs.chmod(&resolved, mode) {
                        // A change refused or failed before it was made: removing the item must not undo it.
                        if recorded && !may_have_changed(&e) {
                            record.moded = None;
                        }
                        return Err(e);
                    }
                    ctx.changes.push(format!("set the mode of {resolved} to {mode:o}"));
                }
            }
            Some(_) => return Ok(Some(format!("{resolved} exists and is not a folder; it is left as it is"))),
        }
        Ok(None)
    }

    fn delete(&self, ctx: &mut CseCtx, fs: &Fs, path: &str, item: &Item) -> Result<Option<String>> {
        let opts = DeleteOptions {
            folder: item.prop_bool("deleteFolder"),
            subfolders: item.prop_bool("deleteSubFolders"),
            files: item.prop_bool("deleteFiles"),
            read_only: item.prop_bool("deleteReadOnly"),
        };
        let ignore = item.prop_bool("deleteIgnoreErrors");
        if let Some(why) = refused(path, true) {
            return Ok(Some(why));
        }
        let p = fs.resolve_parent(path)?;
        if let Some(why) = refused(&p, true) {
            return Ok(Some(why));
        }
        match fs.meta(&p)? {
            None => return Ok(None),
            Some(m) if m.kind == Kind::Symlink => return Ok(Some(format!("{p} is a symbolic link: a Folder item does not follow it"))),
            Some(m) if m.kind != Kind::Dir => return Ok(Some(format!("{p} is not a folder; it is left as it is"))),
            Some(_) => {}
        }
        let d = fs.delete_tree(&p, opts)?;
        if d.removed > 0 {
            ctx.changes.push(format!("deleted {} file(s) and folder(s) in {p}", d.removed));
        }
        if !d.errors.is_empty() {
            if !ignore {
                bail!("could not delete: {}", d.errors.join("; "));
            }
            ctx.warnings.extend(d.errors.iter().map(|e| format!("{e} (ignored: the item ignores deletion errors)")));
        }
        Ok((!d.refused.is_empty()).then(|| format!("kept: {}", d.refused.join("; "))))
    }
}

impl Handler for FoldersHandler {
    type Record = FolderRecord;

    fn kind(&self, _item: &Item) -> String {
        "Folder".into()
    }

    fn same_target(&self, _ctx: &CseCtx, pi: &PrefItem, record: &FolderRecord) -> bool {
        record.path.is_empty() || self.path(&pi.item).is_ok_and(|p| p == record.path)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut FolderRecord) -> Result<Option<String>> {
        let item = &pi.item;
        if !item.remove_policy {
            *record = FolderRecord::default();
        }
        let path = match self.path(item) {
            Ok(p) => p,
            Err(why) => return Ok(Some(why)),
        };
        record.path = path.clone();
        let fs = self.vars.fs(ctx.sys);
        skip_refusals(match item.action {
            Action::Delete => self.delete(ctx, &fs, &path, item),
            Action::Replace => match self.delete(ctx, &fs, &path, item) {
                Ok(None) => self.create(ctx, &fs, &path, item, record),
                other => other,
            },
            Action::Create | Action::Update => self.create(ctx, &fs, &path, item, record),
        })
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &FolderRecord) -> Result<Option<String>> {
        let fs = self.vars.fs(ctx.sys);
        skip_refusals(self.revert_with(ctx, &fs, record))
    }
}

impl FoldersHandler {
    fn revert_with(&self, ctx: &mut CseCtx, fs: &Fs, record: &FolderRecord) -> Result<Option<String>> {
        // A folder whose parent is gone or now a link is not followed.
        let reachable = |p: &str| -> Result<bool> { Ok(fs.dir_id(super::fsops::split(p)?.0)?.is_some()) };
        if let Some((p, mode)) = &record.moded {
            if let Some(why) = refused(p, false) {
                return Ok(Some(why));
            }
            if reachable(p)? && fs.meta(p)?.is_some_and(|m| m.kind == Kind::Dir) {
                fs.chmod(p, *mode)?;
                ctx.changes.push(format!("set the mode of {p} back to {mode:o}"));
            }
        }
        // Only the first folder kept is warned about: the ones above it are
        // kept because they hold it.
        let mut warned = false;
        remove_made_dirs(fs, &record.created, |d, what| match what {
            MadeDir::Removed => ctx.changes.push(format!("removed {d}")),
            MadeDir::Kept if !warned => {
                warned = true;
                ctx.warnings.push(format!("{d} is not empty: it is kept"));
            }
            _ => {}
        })?;
        Ok(None)
    }
}

/// Computer Configuration > Preferences > Windows Settings > Folders.
pub struct Folders;

impl Cse for Folders {
    fn id(&self) -> &'static str {
        "gpp-folders"
    }
    fn name(&self) -> &'static str {
        "Folders"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let mut h = FoldersHandler { vars: ScopeVars::new(ctx, Scope::Machine) };
        process(ctx, Scope::Machine, FILE, &mut h)
    }
}

/// User Configuration > Preferences > Windows Settings > Folders: as the user.
pub struct FoldersUser;

impl Cse for FoldersUser {
    fn id(&self) -> &'static str {
        "gpp-folders-user"
    }
    fn name(&self) -> &'static str {
        "Folders (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        if ctx.user.is_none() {
            return Ok(Outcome::NotApplicable("no user".into()));
        }
        let mut h = FoldersHandler { vars: ScopeVars::new(ctx, Scope::User) };
        process(ctx, Scope::User, FILE, &mut h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::vars::testing::{gpo, jdoe};
    use crate::cse::gpp::ItemOutcome;
    use crate::cse::testing::Harness;
    use crate::cse::CseStatus;
    use std::os::unix::fs::PermissionsExt;

    fn folder(uid: &str, path: &str, action: &str, extra: &str, opts: &str) -> String {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        format!(
            r#"<Folder clsid="{{07DA02F5-F9CD-4397-A550-4AE21B6B4BD3}}" name="{name}" status="{name}" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {extra}><Properties action="{action}" path="{path}" {opts}/></Folder>"#
        )
    }

    fn folders_xml(items: &[String]) -> String {
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Folders clsid=\"{{77CC39E7-3D16-4f8f-AF86-EC0BBEE2C861}}\">{}</Folders>", items.concat())
    }

    const ATTRS: &str = r#"readOnly="0" archive="1" hidden="0""#;
    const ALL: &str = r#"readOnly="0" archive="0" hidden="0" deleteIgnoreErrors="0" deleteFolder="1" deleteSubFolders="1" deleteFiles="1" deleteReadOnly="1""#;
    const RP: &str = r#"removePolicy="1""#;

    fn mode(h: &Harness, p: &str) -> u32 {
        std::fs::metadata(h.sys.path(p)).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn create_update_and_remove() {
        let mut h = Harness::new();
        h.put("/srv/existing/f", "x");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &folders_xml(&[
                folder("1", "%ProgramData%\\Acme\\cache", "C", RP, ATTRS),
                folder("2", "/srv/existing", "U", RP, r#"readOnly="1" archive="0" hidden="0""#),
                folder("3", "/srv/tattoo", "U", "", ATTRS),
            ]),
        );
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.sys.path("/var/lib/Acme/cache").is_dir());
        assert_eq!(mode(&h, "/var/lib/Acme/cache"), 0o755);
        assert_eq!(mode(&h, "/srv/existing"), 0o555);
        assert!(h.sys.path("/srv/tattoo").is_dir());

        // Something was put in one of the folders it created: that one stays.
        h.put("/var/lib/Acme/cache/data", "d");
        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items.iter().filter(|i| i.outcome == ItemOutcome::Removed).count(), 2);
        assert!(h.sys.path("/var/lib/Acme/cache/data").exists());
        assert!(r.warnings.iter().any(|w| w.contains("/var/lib/Acme/cache is not empty")), "{:?}", r.warnings);
        assert_eq!(mode(&h, "/srv/existing"), 0o755, "mode restored");
        assert!(h.sys.path("/srv/tattoo").is_dir(), "tattooed");
    }

    #[test]
    fn delete_options() {
        let mut h = Harness::new();
        h.put("/srv/data/a.txt", "a");
        h.put("/srv/data/sub/b.txt", "b");
        h.put("/srv/logs/x.log", "x");
        h.put("/srv/logs/keep/y.log", "y");
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &folders_xml(&[
                folder("1", "/srv/data", "D", "", ALL),
                folder(
                    "2",
                    "/srv/logs",
                    "D",
                    "",
                    r#"readOnly="0" archive="0" hidden="0" deleteIgnoreErrors="0" deleteFolder="0" deleteSubFolders="0" deleteFiles="1" deleteReadOnly="0""#,
                ),
            ]),
        );
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(!h.sys.path("/srv/data").exists());
        assert!(!h.sys.path("/srv/logs/x.log").exists());
        assert!(h.sys.path("/srv/logs/keep/y.log").exists(), "subfolders were not asked for");
    }

    #[test]
    fn read_only_files_and_ignore_errors() {
        let mut h = Harness::new();
        h.put("/srv/ro/locked", "l");
        std::fs::set_permissions(h.sys.path("/srv/ro/locked"), std::fs::Permissions::from_mode(0o444)).unwrap();
        let no_ro = r#"readOnly="0" archive="0" hidden="0" deleteIgnoreErrors="0" deleteFolder="1" deleteSubFolders="1" deleteFiles="1" deleteReadOnly="0""#;
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/ro", "D", "", no_ro)]));
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Error);
        assert!(r.items[0].detail.as_deref().unwrap().contains("read-only"), "{:?}", r.items);
        assert!(h.sys.path("/srv/ro/locked").exists());

        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &folders_xml(&[folder("1", "/srv/ro", "D", "", &no_ro.replace(r#"deleteIgnoreErrors="0""#, r#"deleteIgnoreErrors="1""#))]),
        );
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(r.warnings.iter().any(|w| w.contains("ignored")), "{:?}", r.warnings);
    }

    #[test]
    fn replace_empties_then_creates() {
        let mut h = Harness::new();
        h.put("/srv/spool/old", "o");
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/spool", "R", "", ALL)]));
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.sys.path("/srv/spool").is_dir());
        assert!(!h.sys.path("/srv/spool/old").exists());
    }

    #[test]
    fn safety_rails() {
        let mut h = Harness::new();
        h.put("/etc/hostname", "linux01\n");
        h.put("/home/jdoe/x", "x");
        h.put("/var/lib/lgp/state.json", "{}");
        h.put("/var/lib/other/x", "x");
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        std::os::unix::fs::symlink("../etc", h.sys.path("/srv/etc-link")).unwrap();
        gpo(
            &mut h,
            "G",
            "Machine",
            FILE,
            &folders_xml(&[
                folder("1", "/etc", "D", "", ALL),
                folder("2", "/", "D", "", ALL),
                folder("3", "/home", "D", "", ALL),
                folder("4", "/srv/etc-link", "D", "", ALL),
                folder("5", "/var/lib", "D", "", ALL),
                folder("6", "/etc/pam.d/x", "C", "", ATTRS),
                folder("7", "C:\\Data", "C", "", ATTRS),
                folder("8", "/srv/etc-link/sudoers.d/x", "C", "", ATTRS),
            ]),
        );
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped), "{:?}", r.items);
        assert!(h.sys.path("/etc/hostname").exists() && h.sys.path("/home/jdoe/x").exists());
        assert!(h.sys.path("/srv/etc-link").exists(), "the link is not deleted through, nor followed");
        assert!(h.sys.path("/var/lib/lgp/state.json").exists());
        assert!(!h.sys.path("/var/lib/other").exists(), "what the rules allow inside is deleted");
        assert!(r.items[4].detail.as_deref().unwrap().contains("/var/lib/lgp"), "{:?}", r.items[4]);
        assert!(!h.sys.path("/etc/pam.d").exists());
        assert!(r.items[7].detail.as_deref().unwrap().contains("/etc/sudoers.d/x"), "the link is resolved before the check: {:?}", r.items[7]);
        assert!(!h.sys.path("/etc/sudoers.d").exists());
    }

    /// Update of a folder inside a folder other users can write to: its mode is
    /// not changed, nothing is recorded, and removing the item later leaves the
    /// mode the admin set meanwhile.
    #[test]
    fn a_refused_mode_change_leaves_no_record() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv/drop/sub")).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/drop"), std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/drop/sub"), std::fs::Permissions::from_mode(0o755)).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/drop/sub", "U", RP, r#"readOnly="1" archive="0" hidden="0""#)]));
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("a folder other users can write to")), "{:?}", r.items);
        assert_eq!(mode(&h, "/srv/drop/sub"), 0o755);
        let st: crate::cse::gpp::Records<FolderRecord> = h.state.cse_get("gpp-folders").unwrap();
        assert!(st.items.values().all(|r| r.record.moded.is_none()), "a refused change leaves no record: {st:?}");

        std::fs::set_permissions(h.sys.path("/srv/drop"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/drop/sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(mode(&h, "/srv/drop/sub"), 0o700, "lgp never changed it");
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    /// A read-only folder created in a folder other users can write to: the
    /// mode change is refused after the folder was made, and the folder is
    /// still recorded, so removing the item deletes it.
    #[test]
    fn folders_created_before_a_failed_mode_change_are_recorded() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv/drop")).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/drop"), std::fs::Permissions::from_mode(0o777)).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/drop/new/sub", "C", RP, r#"readOnly="1" archive="0" hidden="0""#)]));
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
        assert!(h.sys.path("/srv/drop/new/sub").is_dir());
        let st: crate::cse::gpp::Records<FolderRecord> = h.state.cse_get("gpp-folders").unwrap();
        let created: Vec<String> = st.items.values().flat_map(|r| r.record.created.clone()).collect();
        assert_eq!(created, vec!["/srv/drop/new".to_string(), "/srv/drop/new/sub".into()]);

        std::fs::set_permissions(h.sys.path("/srv/drop"), std::fs::Permissions::from_mode(0o755)).unwrap();
        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(!h.sys.path("/srv/drop/new").exists(), "the folders it created are gone");
        assert!(h.sys.path("/srv/drop").is_dir());
    }

    fn recorded(h: &Harness) -> Vec<FolderRecord> {
        let st: crate::cse::gpp::Records<FolderRecord> = h.state.cse_get("gpp-folders").unwrap();
        st.items.values().map(|r| r.record.clone()).collect()
    }

    /// AC4: a Folder Create whose last name is too long for any entry fails
    /// after making the folders before it: they are recorded, and removing the
    /// item deletes them.
    #[test]
    fn ac4_folders_made_before_a_failed_create_are_recorded() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        let path = format!("/srv/new/{}", "n".repeat(256));
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", &path, "C", RP, ATTRS)]));
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert!(h.sys.path("/srv/new").is_dir());
        let created: Vec<String> = recorded(&h).into_iter().flat_map(|r| r.created).collect();
        assert_eq!(created, vec!["/srv/new".to_string()]);

        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(!h.sys.path("/srv/new").exists(), "the folder it made is gone");
        assert!(h.sys.path("/srv").is_dir());
    }

    /// AC2: a folder lgp made, then a refresh after the admin removed its
    /// existing parent makes both: the record lists the parent after its
    /// subfolder. Removing the item removes both, with no warning.
    #[test]
    fn ac2_folders_made_again_with_their_parent_are_all_removed() {
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv/new")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/new/sub", "C", RP, ATTRS)]));
        h.run(&Folders);
        std::fs::remove_dir_all(h.sys.path("/srv/new")).unwrap();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Applied, "{:?}", r.items);
        let created: Vec<String> = recorded(&h).into_iter().flat_map(|r| r.created).collect();
        assert_eq!(created, vec!["/srv/new/sub".to_string(), "/srv/new".into()]);

        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert!(!h.sys.path("/srv/new").exists(), "the folders it made are gone");
        assert!(h.sys.path("/srv").is_dir());
        assert_eq!(r.changes, vec!["removed /srv/new/sub".to_string(), "removed /srv/new".into()]);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    /// AC3: a record in made order (parent first) removes both folders; when
    /// the item's folder holds the admin's file, it and the folder above it
    /// are kept, with one warning, for the item's folder.
    #[test]
    fn ac3_folders_in_made_order_are_removed_unless_they_hold_something() {
        for admin_file in [false, true] {
            let mut h = Harness::new();
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/new/sub", "C", RP, ATTRS)]));
            h.run(&Folders);
            let created: Vec<String> = recorded(&h).into_iter().flat_map(|r| r.created).collect();
            assert_eq!(created, vec!["/srv/new".to_string(), "/srv/new/sub".into()]);
            if admin_file {
                h.put("/srv/new/sub/data", "mine");
            }

            h.gpo_dirs.clear();
            let r = h.run(&Folders);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
            if admin_file {
                assert_eq!(h.file("/srv/new/sub/data").as_deref(), Some("mine"));
                assert!(r.changes.is_empty(), "{:?}", r.changes);
                assert_eq!(r.warnings, vec!["/srv/new/sub is not empty: it is kept".to_string()]);
            } else {
                assert!(!h.sys.path("/srv/new").exists(), "the folders it made are gone");
                assert_eq!(r.changes, vec!["removed /srv/new/sub".to_string(), "removed /srv/new".into()]);
                assert!(r.warnings.is_empty(), "{:?}", r.warnings);
            }
        }
    }

    /// The item's folder is removed (or already gone) and the folder above
    /// it holds the admin's file: that one is kept, with one warning for it.
    #[test]
    fn a_kept_parent_is_warned_about_when_the_items_folder_went() {
        for already_gone in [false, true] {
            let mut h = Harness::new();
            std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
            gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/new/sub", "C", RP, ATTRS)]));
            h.run(&Folders);
            h.put("/srv/new/data", "mine");
            if already_gone {
                std::fs::remove_dir(h.sys.path("/srv/new/sub")).unwrap();
            }

            h.gpo_dirs.clear();
            let r = h.run(&Folders);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
            assert!(!h.sys.path("/srv/new/sub").exists());
            assert_eq!(h.file("/srv/new/data").as_deref(), Some("mine"));
            let removed: Vec<String> = if already_gone { vec![] } else { vec!["removed /srv/new/sub".into()] };
            assert_eq!(r.changes, removed);
            assert_eq!(r.warnings, vec!["/srv/new is not empty: it is kept".to_string()]);
        }
    }

    /// A removal that fails partway still reports the folders it removed
    /// before the error.
    #[test]
    fn folders_removed_before_an_error_are_reported() {
        use crate::cse::gpp::fsops::{Fault, FAULT_FOR_TESTS};
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv")).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/w/x/y", "C", RP, ATTRS)]));
        h.run(&Folders);
        // /srv/w/x cannot be removed (root may anyway, so then it is injected).
        std::fs::set_permissions(h.sys.path("/srv/w"), std::fs::Permissions::from_mode(0o555)).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = Some((Fault::BeforeChange, "/srv/w/x".into())));
        }

        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        std::fs::set_permissions(h.sys.path("/srv/w"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert_eq!(r.changes, vec!["removed /srv/w/x/y".to_string()]);
        assert!(h.sys.path("/srv/w/x").is_dir());
    }

    /// AC6: an Update whose mode change fails before it is made (not a
    /// refusal; injected, since the test may run as root) records no old
    /// mode, and removing the item leaves the mode the admin set meanwhile.
    #[test]
    fn ac6_a_mode_change_that_fails_before_it_is_made_records_no_mode() {
        use crate::cse::gpp::fsops::{Fault, FAULT_FOR_TESTS};
        let mut h = Harness::new();
        std::fs::create_dir_all(h.sys.path("/srv/existing")).unwrap();
        std::fs::set_permissions(h.sys.path("/srv/existing"), std::fs::Permissions::from_mode(0o755)).unwrap();
        gpo(&mut h, "G", "Machine", FILE, &folders_xml(&[folder("1", "/srv/existing", "U", RP, r#"readOnly="1" archive="0" hidden="0""#)]));
        FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = Some((Fault::BeforeChange, "/srv/existing".into())));
        let r = h.run(&Folders);
        FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = None);
        assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
        assert!(r.items[0].detail.as_deref().is_some_and(|d| d.contains("cannot set the mode of /srv/existing")), "{:?}", r.items);
        assert_eq!(mode(&h, "/srv/existing"), 0o755);
        assert!(recorded(&h).iter().all(|r| r.moded.is_none()), "{:?}", recorded(&h));

        std::fs::set_permissions(h.sys.path("/srv/existing"), std::fs::Permissions::from_mode(0o700)).unwrap();
        h.gpo_dirs.clear();
        let r = h.run(&Folders);
        assert_eq!(r.items[0].outcome, ItemOutcome::Removed, "{:?}", r.items);
        assert_eq!(mode(&h, "/srv/existing"), 0o700, "lgp never changed it");
        assert!(r.changes.is_empty(), "{:?}", r.changes);
    }

    #[test]
    fn gpmc_fixture() {
        let mut h = Harness::new();
        h.put("/var/cache/acme-old/a/b", "x");
        let xml = include_str!("../../../../lgp-core/tests/fixtures/gpp/Folders.xml");
        gpo(&mut h, "Linux Base", "Machine", FILE, xml);
        let r = h.run(&Folders);
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.sys.path("/var/lib/Acme").is_dir());
        assert!(!h.sys.path("/var/cache/acme-old").exists());
    }

    #[test]
    fn user_folders() {
        let mut h = Harness::new();
        let u = jdoe();
        gpo(
            &mut h,
            "G",
            "User",
            FILE,
            &folders_xml(&[folder("1", "%UserProfile%\\Projects", "U", RP, ATTRS), folder("2", "%DesktopDir%\\Inbox", "U", RP, ATTRS)]),
        );
        let r = h.run_with(&FoldersUser, None, Some(&u));
        assert_eq!(r.status, CseStatus::Ok, "{:?} {:?}", r.detail, r.items);
        assert!(h.sys.path("/home/jdoe/Projects").is_dir() && h.sys.path("/home/jdoe/Desktop/Inbox").is_dir());
        h.gpo_dirs.clear();
        h.run_with(&FoldersUser, None, Some(&u));
        assert!(!h.sys.path("/home/jdoe").exists());
    }
}
