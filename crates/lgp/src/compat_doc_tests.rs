//! docs/COMPATIBILITY.md names every interface lgp 1.0 freezes (task
//! iface-compat-doc). These tests fail when the code has a subcommand, flag,
//! Linux policy, `/var/lib/lgp` path, extension id or Invoke-LgpUpdate.ps1
//! parameter that the document does not name, so it cannot fall behind
//! silently. Later interface tasks extend them.
//!
//! AC1: the inventory (every subcommand and flag, exit code, `/var/lib/lgp`
//! file, policy and script parameter). AC2: the semver rules table and what is
//! not stable. AC3: README links to the document.

use crate::Cli;
use clap::CommandFactory;
use lgp_core::defs::{Definitions, Element, Policy, PolicyClass};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DOC: &str = include_str!("../../../docs/COMPATIBILITY.md");
const README: &str = include_str!("../../../README.md");
const PS_SCRIPT: &str = include_str!("../../../tools/windows/Invoke-LgpUpdate.ps1");

/// The table row of `doc` whose first cell is `` `first` ``.
fn row_in<'a>(doc: &'a str, first: &str) -> Option<&'a str> {
    let start = format!("| `{first}`");
    doc.lines().find(|l| l.starts_with(&start) && l[start.len()..].starts_with([' ', '|']))
}

/// The table row whose first cell is `` `first` ``.
fn row(first: &str) -> &'static str {
    row_in(DOC, first).unwrap_or_else(|| panic!("docs/COMPATIBILITY.md has no table row for `{first}`"))
}

/// The text of the section that starts with the heading `heading`, up to the next `## `.
fn section(heading: &str) -> &'static str {
    let at = DOC.find(&format!("\n{heading}\n")).unwrap_or_else(|| panic!("docs/COMPATIBILITY.md has no heading {heading:?}"));
    let body = &DOC[at + heading.len() + 2..];
    &body[..body.find("\n## ").unwrap_or(body.len())]
}

/// What a row must name for one argument: `--long`, with its value name as
/// `--help` prints it (`--ou <OU>`: the doc had drifted to `<DN>`), `-s`,
/// `<POSITIONAL>` and a positional's possible values.
fn arg_names(a: &clap::Arg) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(l) = a.get_long() {
        let value = a.get_value_names().and_then(|v| v.first()).map_or_else(|| a.get_id().as_str().to_uppercase(), |v| v.to_string());
        // The whole token, closing backtick included: `--dry` is not named by `--dry-run`.
        names.push(if a.get_action().takes_values() { format!("`--{l} <{value}>`") } else { format!("`--{l}`") });
    }
    if let Some(s) = a.get_short() {
        names.push(format!("`-{s}`"));
    }
    if a.is_positional() {
        names.push(format!("`<{}>`", a.get_id().as_str().to_uppercase()));
        names.extend(a.get_possible_values().iter().map(|v| format!("`{}`", v.get_name())));
    }
    names
}

/// The names (see [`arg_names`]) of `cmd`'s arguments that `row` does not name.
fn unnamed_args(row: &str, cmd: &clap::Command) -> Vec<String> {
    cmd.get_arguments().flat_map(arg_names).filter(|n| !row.contains(n.as_str())).collect()
}

/// A flag is named only by its whole token: a value-less `--dry` is not
/// named by `` `--dry-run` ``, and a value flag needs its `<VALUE>` (issue #86).
#[test]
fn compat_doc_flag_match_is_the_whole_token() {
    use clap::{Arg, ArgAction, Command};
    let flag = |l: &'static str| Arg::new(l).long(l).action(ArgAction::SetTrue);
    let value = |l: &'static str| Arg::new(l).long(l).action(ArgAction::Set);
    let cmd = Command::new("update").args([flag("force"), flag("dry-run"), flag("dry"), value("user"), value("us"), value("out")]);
    let row = "| `lgp update` | `--force`, `--user <USER>`, `--dry-run`, `--out` |";
    assert_eq!(unnamed_args(row, &cmd), ["`--dry`", "`--us <US>`", "`--out <OUT>`"]);
    let all = "| `lgp update` | `--force`, `--user <USER>`, `--dry-run`, `--dry`, `--us <US>`, `--out <OUT>` |";
    assert_eq!(unnamed_args(all, &cmd), Vec::<String>::new());
}

#[test]
fn compat_doc_ac1_names_every_subcommand_and_flag() {
    let cli = Cli::command();
    let mut missing = Vec::new();
    let mut check = |first: String, cmd: &clap::Command| {
        let r = row(&first);
        missing.extend(unnamed_args(r, cmd).into_iter().map(|n| format!("{first}: {n}")));
    };
    check("lgp".into(), &cli);
    let subcommands: Vec<&str> = cli.get_subcommands().map(|s| s.get_name()).collect();
    // Hidden ones too: lgp.service, lgp-scripts.service and the PAM line call them.
    for name in ["join", "leave", "update", "result", "admx", "policies", "daemon", "scripts", "pam"] {
        assert!(subcommands.contains(&name), "the parser lost `lgp {name}`: {subcommands:?}");
    }
    for sub in cli.get_subcommands() {
        check(format!("lgp {}", sub.get_name()), sub);
    }
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 3 does not name: {missing:#?}");
}

/// The exit-code table lists every code `Exit` (crates/lgp/src/exit.rs) has,
/// names each reason in its code's row, and lists no other code.
#[test]
fn compat_doc_ac1_names_every_exit_code() {
    use crate::Exit;
    let codes = section("### Exit codes");
    for exit in Exit::ALL {
        let start = format!("| {} |", exit.code());
        let row = codes.lines().find(|l| l.starts_with(&start)).unwrap_or_else(|| panic!("no row {start}"));
        assert!(row.contains(&format!("`{exit:?}`")), "row {start} does not name `{exit:?}`");
    }
    for line in codes.lines().filter(|l| l.starts_with("| ") && !l.starts_with("| Code")) {
        let code = line[2..].split(' ').next().unwrap();
        if let Ok(code) = code.parse::<i32>() {
            assert!(Exit::ALL.iter().any(|e| e.code() == code), "the table lists exit code {code}, which lgp does not use");
        }
    }
}

/// Section 4 names the schema of `lgp result --json` and every top-level
/// field the schema declares (iface-cli-contract AC4).
#[test]
fn compat_doc_ac4_names_the_json_schema_and_its_fields() {
    let json = section("## 4. Machine-readable output");
    assert!(json.contains("[docs/schema/rsop.schema.json](schema/rsop.schema.json)"), "section 4 does not link the schema");
    let schema: serde_json::Value = serde_json::from_str(include_str!("../../../docs/schema/rsop.schema.json")).unwrap();
    let missing: Vec<&String> = schema["properties"].as_object().unwrap().keys().filter(|k| !json.contains(&format!("`{k}`"))).collect();
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 4 does not name: {missing:?}");
}

/// REV-compat-3: section 4 names `values_by_name` as the field scripts read,
/// the labels are display text, and section 1 and the semver table agree that
/// rewording a label is a patch-level change.
#[test]
fn compat_doc_values_by_name_is_the_key_for_scripts_and_labels_are_patch_level() {
    let json = section("## 4. Machine-readable output");
    assert!(row_in(json, "settings").expect("the settings row").contains("`values_by_name`"), "the settings row does not name `values_by_name`");
    assert!(json.contains("Scripts read a policy's values from `settings[].values_by_name`"), "section 4 does not tell scripts to read `values_by_name`");
    let not_stable = section("## Not stable");
    for field in ["`settings[].name`", "`settings[].category`", "`settings[].values`"] {
        assert!(not_stable.contains(field), "Not stable does not name {field}");
    }
    // The section 1 sentence that lets a patch release reword text names only
    // what the semver table's Patch column does: ranges and defaults are not
    // text (lgp applies a default, so it shows in `values_by_name`).
    let s1 = section("## 1. Linux policies (ADMX/ADML)").split("\n\n").map(|p| p.replace('\n', " ")).collect::<Vec<_>>();
    let patch = s1.iter().find(|p| p.contains("a patch release may reword them")).expect("section 1 says a patch release may reword labels");
    // The whole sentence: from the end of the one before it to its own full stop.
    let at = patch.find("a patch release may reword them").unwrap();
    let start = patch[..at].rfind(". ").map_or(0, |i| i + 2);
    let patch_sentence = &patch[start..at + patch[at..].find(". ").unwrap_or(patch.len() - at)];
    assert!(patch_sentence.contains("labels"), "{patch}");
    for not_text in ["range", "default"] {
        assert!(!patch_sentence.contains(not_text), "section 1 lets a patch release change {not_text}s: {patch}");
    }
    assert!(!s1.iter().any(|p| p.contains("a minor release may reword")), "section 1 still says a minor release rewords labels");
    let rules = section("## Semver rules");
    let row = rules.lines().find(|l| l.starts_with("| Linux policies (ADMX) |")).expect("the ADMX semver row");
    let cells: Vec<&str> = row.split(" | ").collect();
    assert!(cells[1].contains("labels"), "the ADMX row's Patch column does not name labels: {row}");
    for not_text in ["range", "default"] {
        assert!(!cells[1].contains(not_text), "the ADMX row's Patch column names {not_text}s: {row}");
    }
    assert!(!cells[2].contains("reword"), "the ADMX row's Minor column rewords too: {row}");
    assert!(cells[2].contains("widen a decimal range") && cells[3].contains("narrow a range"), "the ADMX row does not place ranges: {row}");
    assert!(cells[3].contains("change an element's default"), "the ADMX row does not place defaults: {row}");
    // Section 4 says how names that are equal once trimmed fold.
    assert!(
        json.replace('\n', " ").contains("the last one in the natural order of the untrimmed names wins, whatever their order in Registry.pol"),
        "section 4 does not say which duplicate name wins"
    );
}

/// Every `.rs` file under `dir`.
pub(crate) fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// `text` without its `#[cfg(test)]` modules (a `mod x;` line, or an inline
/// `mod x { ... }` to its closing brace); each removed line stays as an empty
/// one, so line numbers still match. A test module can sit at the top of a
/// file (`cse/updates.rs`), so cutting at the first one would drop real code.
pub(crate) fn non_test_code(text: &str) -> String {
    const MARK: &str = "#[cfg(test)]\n";
    let text = text.replace("\r\n", "\n");
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(i) = rest.find(MARK) {
        let after = &rest[i + MARK.len()..];
        let item = after.trim_start_matches([' ', '\t']);
        let decl = item.trim_start_matches("pub(crate) ").trim_start_matches("pub(super) ").trim_start_matches("pub ");
        let line_end = decl.find('\n').unwrap_or(decl.len());
        let end = if !decl.starts_with("mod ") {
            out.push_str(&rest[..i + MARK.len()]);
            rest = after;
            continue;
        } else if decl[..line_end].trim_end().ends_with(';') {
            line_end
        } else {
            let open = decl.find('{').expect("an inline test module");
            open + closing_brace(&decl[open..]) + 1
        };
        out.push_str(&rest[..i]);
        let skipped_to = rest.len() - decl.len() + end;
        out.extend(rest[i..skipped_to].chars().filter(|&c| c == '\n'));
        rest = &rest[skipped_to..];
    }
    out.push_str(rest);
    out
}

/// The byte offset of the last byte of the string, raw string, character
/// literal or comment that starts at byte `i` of `code` (the end of `code`
/// if it is not closed), or `None` if none starts there.
fn token_end(code: &str, i: usize) -> Option<usize> {
    let b = code.as_bytes();
    let last = code.len() - 1;
    match b[i] {
        b'/' if b.get(i + 1) == Some(&b'/') => Some(code[i..].find('\n').map_or(last, |e| i + e)),
        b'/' if b.get(i + 1) == Some(&b'*') => Some(code[i + 2..].find("*/").map_or(last, |e| i + 2 + e + 1)),
        b'r' if matches!(b.get(i + 1), Some(b'"' | b'#')) && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) => {
            let hashes = code[i + 1..].bytes().take_while(|&c| c == b'#').count();
            let close = format!("\"{}", "#".repeat(hashes));
            let start = i + 2 + hashes;
            Some(code.get(start..).and_then(|r| r.find(&close)).map_or(last, |e| start + e + close.len() - 1))
        }
        b'"' => {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            Some(j.min(last))
        }
        // A character literal ('{', '\'', ')'); a lifetime ('a) has no closing quote.
        b'\'' if b.get(i + 1) == Some(&b'\\') => code.get(i + 3..)?.find('\'').map(|e| i + 3 + e),
        b'\'' if b.get(i + 2) == Some(&b'\'') => Some(i + 2),
        _ => None,
    }
}

/// The byte offset of the `}` that closes the `{` that `code` starts with,
/// past braces in strings, character literals and comments.
fn closing_brace(code: &str) -> usize {
    let b = code.as_bytes();
    let (mut i, mut depth) = (0, 0usize);
    while i < b.len() {
        if let Some(end) = token_end(code, i) {
            i = end + 1;
            continue;
        }
        match b[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("no closing brace for an inline test module")
}

/// The lines of non-test code under `src` (every `.rs` file there but
/// `state_paths.rs` and `*tests.rs`, without `#[cfg(test)]` modules) that
/// spell `/var/lib/lgp` or name `STATE_DIR`, as `file:line: text`.
fn state_paths_outside_their_module(src: &Path) -> Vec<String> {
    let mut files = Vec::new();
    rust_files(src, &mut files);
    files.sort();
    let mut found = Vec::new();
    for file in files {
        let name = file.strip_prefix(src).unwrap().to_string_lossy().replace('\\', "/");
        if name == "state_paths.rs" || name.ends_with("tests.rs") {
            continue;
        }
        let code = non_test_code(&std::fs::read_to_string(&file).unwrap());
        for (n, line) in code.lines().enumerate() {
            if line.contains("/var/lib/lgp") || line.contains("STATE_DIR") {
                found.push(format!("{name}:{}: {}", n + 1, line.trim()));
            }
        }
    }
    found
}

/// Issue #159: every path under `/var/lib/lgp` is built in `state_paths.rs`,
/// where [`crate::state_paths::DOCUMENTED`] lists it. A plain search, so no
/// form of a macro, a join or a format string elsewhere escapes it.
#[test]
fn compat_doc_state_paths_are_built_in_one_place() {
    let outside = state_paths_outside_their_module(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    assert!(
        outside.is_empty(),
        "build each path under /var/lib/lgp in state_paths.rs, with its DOCUMENTED entry, and use it from there:\n{}",
        outside.join("\n")
    );
}

/// The `/var/lib/lgp/...` paths `section` names as code spans that
/// `documented` lacks, and the `documented` entries `section` does not name.
fn state_path_mismatches(section: &str, documented: &[&str]) -> (BTreeSet<String>, BTreeSet<String>) {
    let named: BTreeSet<String> =
        section.match_indices("`/var/lib/lgp/").map(|(i, _)| &section[i + 1..]).map(|rest| rest[..rest.find('`').unwrap_or(rest.len())].to_string()).collect();
    let documented: BTreeSet<String> = documented.iter().map(|p| p.to_string()).collect();
    (named.difference(&documented).cloned().collect(), documented.difference(&named).cloned().collect())
}

/// Section 5 and [`crate::state_paths::DOCUMENTED`] name the same paths under
/// `/var/lib/lgp`, both ways.
#[test]
fn compat_doc_ac1_names_every_var_lib_lgp_path() {
    let documented = crate::state_paths::DOCUMENTED;
    assert_eq!(documented.iter().collect::<BTreeSet<_>>().len(), documented.len(), "DOCUMENTED names a path twice");
    let (not_in_code, not_in_doc) = state_path_mismatches(section("## 5. Files and paths"), documented);
    assert!(not_in_doc.is_empty(), "docs/COMPATIBILITY.md section 5 does not name: {not_in_doc:#?}");
    assert!(not_in_code.is_empty(), "section 5 names paths state_paths.rs does not list in DOCUMENTED: {not_in_code:#?}");
}

/// Each check above fails on what it is there to catch.
#[test]
fn compat_doc_state_path_checks_fail_on_a_gap() {
    let section = "| `/var/lib/lgp/state.json` | ... |\n| `/var/lib/lgp/rsop/<key>.json` | ... |\n";
    let (extra, missing) = state_path_mismatches(section, &["/var/lib/lgp/state.json", "/var/lib/lgp/rsop/<key>.json"]);
    assert!(extra.is_empty() && missing.is_empty(), "{extra:?} {missing:?}");
    // A path added to DOCUMENTED but not to the document.
    let (_, missing) = state_path_mismatches(section, &["/var/lib/lgp/state.json", "/var/lib/lgp/rsop/<key>.json", "/var/lib/lgp/new.json"]);
    assert_eq!(missing, BTreeSet::from(["/var/lib/lgp/new.json".to_string()]));
    // A path the document names that DOCUMENTED dropped.
    let (extra, _) = state_path_mismatches(section, &["/var/lib/lgp/state.json"]);
    assert_eq!(extra, BTreeSet::from(["/var/lib/lgp/rsop/<key>.json".to_string()]));
    // Outside state_paths.rs, any spelling of the directory or of STATE_DIR is
    // found, in a file deep in the tree too; test code and the module are not.
    let dir = std::env::temp_dir().join(format!("lgp-state-paths-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cse/gpp")).unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
    write("state_paths.rs", "pub const STATE_DIR: &str = \"/var/lib/lgp\";\n");
    write("x_tests.rs", "fn t() { let _ = sys.path(STATE_DIR).join(\"t.json\"); }\n");
    write(
        "cse/gpp/new.rs",
        "fn f(sys: &Sys) {\n    let _ = sys.path(crate::state_paths::STATE_DIR).join(\"a.json\");\n}\n#[cfg(test)]\nmod tests {\n    const T: &str = \"/var/lib/lgp/t.json\";\n}\n",
    );
    write("raw.rs", "// the record\nconst P: &str = r\"/var/lib/lgp/b.json\";\n");
    let found = state_paths_outside_their_module(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        found,
        ["cse/gpp/new.rs:2: let _ = sys.path(crate::state_paths::STATE_DIR).join(\"a.json\");", "raw.rs:2: const P: &str = r\"/var/lib/lgp/b.json\";",]
    );
}

/// iface-state-version AC4: every file under /var/lib/lgp says whether it is
/// versioned (with the format this lgp writes), a cache lgp writes again, or a
/// file lgp does not parse.
#[test]
fn compat_doc_state_version_ac4_every_state_file_is_versioned_or_a_cache() {
    let rows: Vec<&str> = section("## 5. Files and paths").lines().filter(|l| l.starts_with("| `/var/lib/lgp/")).collect();
    assert!(rows.len() >= 8, "{rows:#?}");
    for r in &rows {
        let format = r.split('|').nth(3).unwrap_or_default().trim();
        assert!(["versioned, ", "cache: ", "not parsed: "].iter().any(|k| format.starts_with(k)), "no format kind in {r}");
    }
    for (path, format) in [("/var/lib/lgp/state.json", crate::state::STATE_FORMAT), ("/var/lib/lgp/join-before.json", crate::join::PENDING_BEFORE_FORMAT)] {
        assert!(row(path).contains(&format!("| versioned, `\"format\": {format}` |")), "{path} does not say format {format}");
    }
}

#[test]
fn compat_doc_ac1_names_paths_units_and_pam_lines() {
    use crate::{config, cse, state_paths, units};
    for p in [
        config::CONFIG_PATH,
        state_paths::STATE_DIR,
        config::CACHE_DIR,
        config::LOCAL_POLICY_DIR,
        config::INSTALLED_BINARY,
        state_paths::STATE_FILE,
        cse::environment::PAM_ENV_FILE,
        units::DEBIAN_PAM_PROFILE_PATH,
        units::PAM_LINE,
        units::PAM_ENV_LINE,
        // What leave finds lgp's SUSE and Arch lines by.
        crate::pam_setup::stack::HOOK_MARKER,
        crate::pam_setup::stack::SSSD_MARKER,
    ] {
        assert!(DOC.contains(p), "docs/COMPATIBILITY.md does not name {p}");
    }
    for (unit, _) in units::UNITS {
        assert!(DOC.contains(&format!("| `{unit}` |")), "no row for {unit}");
    }
}

#[test]
fn compat_doc_ac1_names_every_policy_element_and_enum_value() {
    let mut missing = Vec::new();
    for p in &Definitions::builtin().policies {
        let r = row(&p.id);
        for e in &p.elements {
            let value_name = format!("`{}`", Definitions::element_value_name(p, e));
            if !r.contains(&value_name) {
                missing.push(value_name);
            }
            if let Element::Enum { items, .. } = e {
                missing.extend(items.iter().map(|i| format!("`{}`", i.value)).filter(|v| !r.contains(v.as_str())).map(|v| format!("{}: {v}", p.id)));
            }
        }
    }
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 1 does not name: {missing:#?}");
}

/// Where each policy's section-1 row in `doc` differs from its definition:
/// the Hive cell must be `HKLM` for class Machine and `HKCU` for class User
/// (no other class has one hive), the Key cell `` `<key>` `` exactly as
/// written, and the Key column's header must name `root`. A changed hive or
/// key moves where GPOs store the setting, so the table must follow it.
fn hive_and_key_mismatches(root: &str, policies: &[Policy], doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let header = format!("| Key under `{root}` |");
    if !doc.contains(&header) {
        out.push(format!("the table header has no {header:?}"));
    }
    for p in policies {
        let Some(r) = row_in(doc, &p.id) else {
            out.push(format!("{}: no row", p.id));
            continue;
        };
        let cells: Vec<&str> = r.split(" | ").collect();
        let (Some(hive), Some(key)) = (cells.get(1), cells.get(3)) else {
            out.push(format!("{}: the row has no Hive and Key cells: {r}", p.id));
            continue;
        };
        match p.class {
            PolicyClass::Machine | PolicyClass::User => {
                let want = if p.class == PolicyClass::Machine { "HKLM" } else { "HKCU" };
                if *hive != want {
                    out.push(format!("{}: Hive is {hive} in the doc, but the definition's class {:?} is {want}", p.id, p.class));
                }
            }
            other => out.push(format!("{}: class {other:?} has no single hive; the table has a Hive cell only for Machine (HKLM) and User (HKCU)", p.id)),
        }
        let want = format!("`{}`", p.key);
        if *key != want {
            out.push(format!("{}: Key is {key} in the doc, but the definition's key is {want}", p.id));
        }
    }
    out
}

/// The comparison sees a wrong hive, a wrong key, a key that is a prefix of
/// the right one (or the other way round), the right hive or key with more
/// text in its cell or only in another cell, a class with no hive, a policy
/// with no row and a wrong registry root, and passes the right rows (issue #86).
#[test]
fn compat_doc_policy_hive_and_key_compare_exactly() {
    let policy = |id: &str, class, key: &str| Policy {
        id: id.into(),
        category: "C".into(),
        class,
        key: key.into(),
        name: "N".into(),
        explain: "E".into(),
        elements: Vec::new(),
    };
    let policies = [
        policy("Right", PolicyClass::Machine, "SSH"),
        policy("UserRight", PolicyClass::User, r"Desktop\GNOME"),
        policy("WrongHive", PolicyClass::Machine, "SSH"),
        policy("WrongKey", PolicyClass::User, "Environment"),
        policy("PrefixKey", PolicyClass::Machine, "SSHD"),
        policy("LongerKey", PolicyClass::Machine, "SSH"),
        policy("BothClass", PolicyClass::Both, "SSH"),
        // Right text in the wrong place, or with more around it: an exact cell compare fails these.
        policy("ExtraKey", PolicyClass::Machine, "SSH"),
        policy("KeyElsewhere", PolicyClass::Machine, "SSH"),
        policy("ExtraHive", PolicyClass::Machine, "SSH"),
        policy("HiveElsewhere", PolicyClass::Machine, "SSH"),
        policy("NoRow", PolicyClass::Machine, "SSH"),
    ];
    let doc = r"
| Policy id | Hive | Category | Key under `Software\Policies\LinuxGP` | Element value names (type) |
|---|---|---|---|---|
| `Right` | HKLM | Linux > SSH Server | `SSH` | none |
| `UserRight` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | none |
| `WrongHive` | HKCU | Linux > SSH Server | `SSH` | none |
| `WrongKey` | HKCU | Linux > Environment | `Kernel` | none |
| `PrefixKey` | HKLM | Linux > SSH Server | `SSH` | none |
| `LongerKey` | HKLM | Linux > SSH Server | `SSHD` | none |
| `BothClass` | HKLM | Linux > SSH Server | `SSH` | none |
| `ExtraKey` | HKLM | Linux > SSH Server | `SSH` (was `Ssh`) | none |
| `KeyElsewhere` | HKLM | Linux > `SSH` | `Kernel` | none |
| `ExtraHive` | HKLM (was HKCU) | Linux > SSH Server | `SSH` | none |
| `HiveElsewhere` | HKCU | Linux > HKLM | `SSH` | none |
";
    assert_eq!(
        hive_and_key_mismatches(r"Software\Policies\LinuxGP", &policies, doc),
        [
            "WrongHive: Hive is HKCU in the doc, but the definition's class Machine is HKLM",
            "WrongKey: Key is `Kernel` in the doc, but the definition's key is `Environment`",
            "PrefixKey: Key is `SSH` in the doc, but the definition's key is `SSHD`",
            "LongerKey: Key is `SSHD` in the doc, but the definition's key is `SSH`",
            "BothClass: class Both has no single hive; the table has a Hive cell only for Machine (HKLM) and User (HKCU)",
            "ExtraKey: Key is `SSH` (was `Ssh`) in the doc, but the definition's key is `SSH`",
            "KeyElsewhere: Key is `Kernel` in the doc, but the definition's key is `SSH`",
            "ExtraHive: Hive is HKLM (was HKCU) in the doc, but the definition's class Machine is HKLM",
            "HiveElsewhere: Hive is HKCU in the doc, but the definition's class Machine is HKLM",
            "NoRow: no row",
        ]
    );
    let other_root = hive_and_key_mismatches(r"Software\Policies\Other", &policies[..2], doc);
    assert_eq!(other_root, [r#"the table header has no "| Key under `Software\\Policies\\Other` |""#]);
}

#[test]
fn compat_doc_ac1_policy_hive_and_key_match_definitions() {
    let d = Definitions::builtin();
    let section1 = section("## 1. Linux policies (ADMX/ADML)");
    let mismatches = hive_and_key_mismatches(&d.registry_root, &d.policies, section1);
    assert!(mismatches.is_empty(), "docs/COMPATIBILITY.md section 1 differs from policies/linux.yaml: {mismatches:#?}");
}

#[test]
fn compat_doc_ac1_names_every_extension_id() {
    let start = DOC.find("Extension ids (`extensions[].id`)").expect("the extension id list");
    let list = &DOC[start..start + DOC[start..].find("The order is not").expect("end of the extension id list")];
    let missing: Vec<String> = crate::cse::all().iter().map(|c| format!("`{}`", c.id())).filter(|id| !list.contains(id.as_str())).collect();
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 4 does not list: {missing:?}");
}

/// The parameter names of the script's `param(...)` block.
fn ps_parameters() -> Vec<String> {
    let text = PS_SCRIPT.replace("\r\n", "\n");
    let start = text.find("\nparam(\n").expect("the script's param block") + "\nparam(\n".len();
    let block = &text[start..start + text[start..].find("\n)").expect("end of the param block")];
    block.match_indices("]$").map(|(i, _)| block[i + 2..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect()).collect()
}

#[test]
fn compat_doc_ac1_names_every_invoke_lgpupdate_parameter() {
    let params = ps_parameters();
    for known in ["Gpo", "OU", "Computer", "Force", "User", "AcceptNewHostKey", "ThrottleLimit", "TimeoutSeconds"] {
        assert!(params.iter().any(|p| p == known), "the scan no longer finds -{known}: {params:?}");
    }
    let missing: Vec<&String> = params.iter().filter(|p| !DOC.contains(&format!("| `-{p}` |"))).collect();
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 6 does not name: {missing:?}");
}

#[test]
fn compat_doc_ac2_semver_table_covers_every_surface_and_names_what_is_not_stable() {
    let rules = section("## Semver rules");
    for surface in [
        "Linux policies (ADMX)",
        "Windows settings lgp reads",
        "Command line",
        "`--json` output",
        "State files (`/var/lib/lgp`)",
        "Configuration (`/etc/lgp`)",
        "Units, PAM lines, binary path",
        "Files lgp writes",
        "`Invoke-LgpUpdate.ps1`",
        "WMI `root\\LinuxGP`",
        "Packages",
    ] {
        assert!(rules.contains(&format!("\n| {surface} |")), "the semver table has no row for {surface}");
    }
    assert!(rules.contains("| Surface | Patch (1.0.x) | Minor (1.x.0) | Major |"));
    let not_stable = section("## Not stable");
    for item in ["human-readable output", "HTML report", "Log and journal lines", "Error messages"] {
        assert!(not_stable.contains(item), "Not stable does not name {item}");
    }
}

#[test]
fn compat_doc_ac3_readme_links_to_it() {
    assert!(README.contains("](docs/COMPATIBILITY.md)"), "README.md does not link to docs/COMPATIBILITY.md");
}
