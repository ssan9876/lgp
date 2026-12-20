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
use lgp_core::defs::{Definitions, Element};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DOC: &str = include_str!("../../../docs/COMPATIBILITY.md");
const README: &str = include_str!("../../../README.md");
const PS_SCRIPT: &str = include_str!("../../../tools/windows/Invoke-LgpUpdate.ps1");

/// The table row whose first cell is `` `first` ``.
fn row(first: &str) -> &'static str {
    let start = format!("| `{first}`");
    DOC.lines()
        .find(|l| l.starts_with(&start) && l[start.len()..].starts_with([' ', '|']))
        .unwrap_or_else(|| panic!("docs/COMPATIBILITY.md has no table row for `{first}`"))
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
        names.push(if a.get_action().takes_values() { format!("`--{l} <{value}>`") } else { format!("`--{l}") });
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

#[test]
fn compat_doc_ac1_names_every_subcommand_and_flag() {
    let cli = Cli::command();
    let mut missing = Vec::new();
    let mut check = |first: String, cmd: &clap::Command| {
        let r = row(&first);
        for a in cmd.get_arguments() {
            missing.extend(arg_names(a).into_iter().filter(|n| !r.contains(n.as_str())).map(|n| format!("{first}: {n}")));
        }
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

/// A plain file name such as `machine.ccache`.
fn is_file_name(v: &str) -> bool {
    v.contains('.') && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Whether `expr` is the state directory: `STATE_DIR` or a path ending in `::STATE_DIR`.
fn is_state_dir(expr: &str) -> bool {
    let e = expr.trim();
    e == "STATE_DIR" || e.ends_with("::STATE_DIR")
}

/// The body of the `"..."` literal `code` starts with, and the code after it.
fn string_literal(code: &str) -> Option<(&str, &str)> {
    if !code.starts_with('"') {
        return None;
    }
    let end = token_end(code, 0).filter(|&e| e > 0 && code.as_bytes()[e] == b'"')?;
    Some((&code[1..end], &code[end + 1..]))
}

/// The comma-separated arguments in `code` up to the `)` that closes the
/// call, past nested brackets, strings, character literals and comments.
fn call_args(code: &str) -> Vec<&str> {
    let b = code.as_bytes();
    let (mut args, mut start, mut depth, mut i) = (Vec::new(), 0, 0usize, 0);
    while i < b.len() {
        if let Some(end) = token_end(code, i) {
            i = end + 1;
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => break,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                args.push(&code[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    args.push(&code[start..i.min(code.len())]);
    args
}

/// Adds `/var/lib/lgp/<tail>`, `tail` cut at the end of its string, its first
/// placeholder, escape or whitespace.
fn add_state_path(found: &mut BTreeSet<String>, tail: &str) {
    let tail = tail[..tail.find(|c: char| "\"{\\".contains(c) || c.is_whitespace()).unwrap_or(tail.len())].trim_end_matches('/');
    if !tail.is_empty() {
        found.insert(format!("/var/lib/lgp/{tail}"));
    }
}

/// Every path under `/var/lib/lgp` that one source file names outside its
/// test modules: `"/var/lib/lgp/..."` literals; `{STATE_DIR}/...` in format
/// strings; `format!("{}/...", STATE_DIR)`, where the placeholder before the
/// `/` is positional (`{}`, `{1}`, `{:.*}`) and its argument is `STATE_DIR` or
/// a path ending in `::STATE_DIR` (each up to the first placeholder, escape or
/// whitespace);
/// `Path::new(STATE_DIR)` or `PathBuf::from(STATE_DIR)` with `.join("...")`
/// literals; and the file-name constants of a module that uses `STATE_DIR`.
fn state_paths_in(source: &str) -> BTreeSet<String> {
    let code = non_test_code(source);
    let code = code.as_str();
    let mut found = BTreeSet::new();
    for marker in ["\"/var/lib/lgp/", "{STATE_DIR}/"] {
        for (i, _) in code.match_indices(marker) {
            add_state_path(&mut found, &code[i + marker.len()..]);
        }
    }
    for (i, _) in code.match_indices("format!(") {
        let Some((fmt, after)) = string_literal(code[i + "format!(".len()..].trim_start()) else { continue };
        let args = after.trim_start().strip_prefix(',').map(call_args).unwrap_or_default();
        let (mut next, mut rest) = (0, fmt);
        while let Some(open) = rest.find('{') {
            rest = &rest[open + 1..];
            if let Some(r) = rest.strip_prefix('{') {
                rest = r; // `{{` is a literal brace
                continue;
            }
            let Some(close) = rest.find('}') else { break };
            let (id, spec) = rest[..close].split_once(':').unwrap_or((&rest[..close], ""));
            if spec.contains(".*") {
                next += 1; // `.*` takes its precision from the next positional argument
            }
            // `{name}` names an argument and takes no positional one.
            let index = if id.is_empty() {
                next += 1;
                Some(next - 1)
            } else {
                id.parse::<usize>().ok()
            };
            rest = &rest[close + 1..];
            if let (Some(tail), Some(_)) = (rest.strip_prefix('/'), index.and_then(|n| args.get(n)).filter(|a| is_state_dir(a))) {
                add_state_path(&mut found, tail);
            }
        }
    }
    for call in ["Path::new(", "PathBuf::from("] {
        for (i, _) in code.match_indices(call) {
            let rest = &code[i + call.len()..];
            let Some(close) = rest.find(')').filter(|&c| is_state_dir(&rest[..c])) else { continue };
            let (mut rest, mut path) = (&rest[close + 1..], String::new());
            while let Some((part, after)) = rest.trim_start().strip_prefix(".join(").and_then(|r| string_literal(r.trim_start())) {
                let Some(after) = after.trim_start().strip_prefix(')') else { break };
                path = if path.is_empty() { part.to_string() } else { format!("{path}/{part}") };
                rest = after;
            }
            add_state_path(&mut found, &path);
        }
    }
    if code.contains("STATE_DIR") {
        for line in code.lines() {
            let l = line.trim_start().trim_start_matches("pub(crate) ").trim_start_matches("pub ");
            let value = l.strip_prefix("const ").and_then(|r| r.split_once(": &str = \"")).map(|(_, v)| v.trim_end_matches("\";"));
            if let Some(v) = value.filter(|v| is_file_name(v)) {
                found.insert(format!("/var/lib/lgp/{v}"));
            }
        }
    }
    found
}

/// Every path under `/var/lib/lgp` that non-test code in this crate names (see [`state_paths_in`]).
fn state_paths() -> BTreeSet<String> {
    let mut files = Vec::new();
    rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let mut found = BTreeSet::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy();
        // Test code, this file included, names paths that need not be in the document.
        if name.ends_with("tests.rs") {
            continue;
        }
        found.extend(state_paths_in(&std::fs::read_to_string(&file).unwrap()));
    }
    found
}

/// The scan finds each form a state path takes in non-test code, and leaves
/// test modules, other directories and placeholder-only names alone (issue
/// #85: `format!("{}/..", crate::config::STATE_DIR)` went unseen).
#[test]
fn compat_doc_state_path_scan_finds_each_form() {
    let source = r#"
use crate::config::{CACHE_DIR, STATE_DIR};
const RECORD: &str = "record.json";
fn paths(sys: &Sys, key: &str) {
    let _ = "/var/lib/lgp/literal.json";
    let _ = format!("{STATE_DIR}/inline/{key}.json");
    let _ = format!("{}/positional.json", STATE_DIR);
    let _ = format!("{}/qualified.json", crate::config::STATE_DIR);
    let _ = format!("{0}/indexed.json", STATE_DIR);
    let _ = format!("{:?} {}/second.json", key, STATE_DIR);
    let _ = format!("{1}/one.json", key, STATE_DIR);
    let _ = format!("{key}/{}/named.json", STATE_DIR);
    let _ = format!("{:.*} {}/precision.json", 2, 1.5, STATE_DIR);
    let _ = format!("{}{}/paren.json", key.trim_end_matches(')'), STATE_DIR);
    let _ = format!("{}{}/quote.json", key.trim_end_matches('"'), STATE_DIR);
    let _ = format!("{}/spaced.json is missing\n", STATE_DIR);
    let _ = format!("{}/escaped.json\n", STATE_DIR);
    let _ = "/var/lib/lgp/trailing.json ";
    let _ = sys.path(format!(
        "{}/wrapped/{}.json",
        crate::config::STATE_DIR,
        key,
    ));
    let _ = Path::new(STATE_DIR).join("joined.json");
    let _ = PathBuf::from(config::STATE_DIR)
        .join("chain")
        .join("link.json");
    // Not state paths:
    let _ = format!("{}/cache.json", CACHE_DIR);
    let _ = format!("{}/mine.json", MY_STATE_DIR);
    let _ = format!("{}/first.json {}", key, STATE_DIR);
    let _ = format!("{0}/zero.json {1}", key, STATE_DIR);
    let _ = format!("{}/{}", STATE_DIR, key);
    let _ = Path::new(CACHE_DIR).join("cache.json");
    let _ = Path::new(STATE_DIR);
}
#[cfg(test)]
mod tests {
    fn t() {
        let _ = format!("{}/test-only.json", STATE_DIR);
        let _ = "/var/lib/lgp/test-literal.json";
    }
}
"#;
    let expected = [
        "literal.json",
        "inline",
        "positional.json",
        "qualified.json",
        "indexed.json",
        "second.json",
        "one.json",
        "named.json",
        "precision.json",
        "paren.json",
        "quote.json",
        "spaced.json",
        "escaped.json",
        "trailing.json",
        "wrapped",
        "joined.json",
        "chain/link.json",
        "record.json",
    ];
    let expected: BTreeSet<String> = expected.iter().map(|p| format!("/var/lib/lgp/{p}")).collect();
    assert_eq!(state_paths_in(source), expected);
}

/// Whether the document names `path` as a code span: `` `path` `` or `` `path/... ``.
fn names_path(path: &str) -> bool {
    let needle = format!("`{path}");
    DOC.match_indices(&needle).any(|(i, _)| matches!(DOC[i + needle.len()..].chars().next(), Some('`' | '/')))
}

#[test]
fn compat_doc_ac1_names_every_var_lib_lgp_path() {
    let found = state_paths();
    // The scan itself must keep finding these, or it would pass on nothing.
    for known in ["state.json", "backup", "backup/gpp", "join-before.json", "rsop", "scripts/machine", "machine.ccache", "watch.ccache"] {
        assert!(found.contains(&format!("/var/lib/lgp/{known}")), "the scan no longer finds /var/lib/lgp/{known}: {found:#?}");
    }
    let missing: Vec<&String> = found.iter().filter(|p| !names_path(p)).collect();
    assert!(missing.is_empty(), "docs/COMPATIBILITY.md section 5 does not name: {missing:#?}");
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
    use crate::{config, cse, state, units};
    for p in [
        config::CONFIG_PATH,
        config::STATE_DIR,
        config::CACHE_DIR,
        config::LOCAL_POLICY_DIR,
        config::INSTALLED_BINARY,
        state::STATE_FILE,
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
