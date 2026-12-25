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

/// `row` without its notes in parentheses, nested ones included.
fn without_notes(row: &str) -> String {
    let mut depth = 0usize;
    row.chars()
        .filter(|c| {
            depth += usize::from(*c == '(');
            let kept = depth == 0;
            depth -= usize::from(*c == ')' && depth > 0);
            kept
        })
        .collect()
}

/// The names (see [`arg_names`]) of `cmd`'s arguments that `row` does not name.
/// Another flag's note, "(not with `--json`)", documents nothing (issue #160).
fn unnamed_args(row: &str, cmd: &clap::Command) -> Vec<String> {
    let row = without_notes(row);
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
    let in_a_note = "| `lgp update` | `--force` (not with `--dry-run` (or `--dry`)), `--user <USER>`, `--us <US>`, `--out <OUT>` |";
    assert_eq!(unnamed_args(in_a_note, &cmd), ["`--dry-run`", "`--dry`"]);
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

/// `code` with each comment, string and character literal made spaces (line
/// breaks kept, so offsets and line numbers still match): code only.
fn code_only(code: &str) -> String {
    let b = code.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match token_end(code, i) {
            Some(end) => {
                for c in &mut out[i..=end] {
                    if *c != b'\n' {
                        *c = b' ';
                    }
                }
                i = end + 1;
            }
            None => i += 1,
        }
    }
    String::from_utf8(out).expect("literals are blanked whole")
}

/// The byte offsets where `word` stands as a whole identifier in `code`.
fn word_at(code: &str, word: &str) -> Vec<usize> {
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    code.match_indices(word).map(|(i, _)| i).filter(|&i| !ident(code[..i].chars().next_back()) && !ident(code[i + word.len()..].chars().next())).collect()
}

/// The macros that make a new string of what they are given: a path built in
/// state_paths.rs may not be among their arguments outside it (issue #175).
const DERIVING_MACROS: &[&str] = &["format!", "format_args!", "write!", "writeln!", "concat!"];

/// The methods that derive another path or name from a path built in
/// state_paths.rs, called on it or given it (issue #175): the receiver of
/// `.name(..)` or the first argument of `Type::name(..)`, and the other
/// arguments, each where [`value_at`] finds a path item. But for the
/// [`RECEIVER_ONLY`] and [`ARGUMENTS_ONLY`] ones. `+` and `+=` are checked
/// apart ([`arithmetic`]).
const DERIVING_CALLS: &[&str] = &[
    "join",
    "with_extension",
    "with_file_name",
    "set_extension",
    "set_file_name",
    "push_str",
    "insert_str",
    "replace",
    "replacen",
    "concat",
    "extend",
    "from_iter",
];

/// The [`DERIVING_CALLS`] whose arguments are no part of what they make: a
/// path given to `replace` is what replaces (a message's `{file}`, or
/// `Option::replace`, `mem::replace`), and `concat` takes none.
const RECEIVER_ONLY: &[&str] = &["replace", "replacen", "concat"];

/// The [`DERIVING_CALLS`] that have no receiver: `PathBuf::from_iter(..)`.
const ARGUMENTS_ONLY: &[&str] = &["from_iter"];

/// The calls that hand on the path they are given as it is: a path item in
/// their argument is the value of the call (`Path::new(STATE_FILE).join(..)`,
/// `sys.path(rsop_file(key)?)`).
const PATH_WRAPPERS: &[&str] = &["Path::new", "PathBuf::from", "String::from", "OsStr::new", "OsString::from", ".path"];

/// The byte ranges of the parts of `code[from..to]` between the commas
/// outside brackets.
fn split_top(code: &str, from: usize, to: usize) -> Vec<(usize, usize)> {
    let (mut parts, mut start, mut depth) = (Vec::new(), from, 0usize);
    for (i, c) in code[from..to].bytes().enumerate().map(|(i, c)| (from + i, c)) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push((start, to));
    parts
}

/// Where, in the expression `code[from..to]` (and `text`, the source it is
/// the [`code_only`] of), one of `words` is the value itself rather than
/// something passed along to another call: a word outside the expression's
/// brackets (`&rsop_file(key)?`, `STATE_FILE.to_string()`), or in the
/// argument of one of [`PATH_WRAPPERS`] there, or the whole string of a
/// [`FORMAT_MACROS`] call there ([`formatted_value`]). In an array or `vec!`, a
/// direct element, and only when another element is a string literal: text
/// glued to the path (`[STATE_FILE, ".bak"]`), where an array of paths and
/// other values is a list of them (`[STATE_FILE, WATCH_CCACHE]`).
fn value_at(text: &str, code: &str, from: usize, to: usize, words: &[String]) -> Option<usize> {
    let from = from + (code[from..to].len() - code[from..to].trim_start().len());
    let to = from + code[from..to].trim().len();
    if from >= to {
        return None;
    }
    let e = &code[from..to];
    let open = if e.starts_with('[') {
        Some(from)
    } else if e.starts_with("vec![") || e.starts_with("vec!(") {
        Some(from + 4)
    } else {
        None
    };
    if let Some(open) = open.filter(|&o| closing(code, o) == to - 1) {
        let elements = split_top(code, open + 1, to - 1);
        let literal = elements.iter().any(|&(a, b)| {
            let t = text[a..b].trim();
            t.starts_with('"') || t.starts_with("r\"") || t.starts_with("r#")
        });
        return elements.iter().filter(|_| literal).filter_map(|&(a, b)| value_at(text, code, a, b, words)).min();
    }
    let hits: Vec<usize> = words.iter().flat_map(|w| word_at(e, w)).collect();
    let mut depth = 0usize;
    let mut found = Vec::new();
    for (i, c) in e.bytes().enumerate() {
        match c {
            b'(' | b'[' | b'{' => {
                if depth == 0 {
                    found.extend(formatted_value(text, code, from, from + i, words));
                }
                if depth == 0 && c == b'(' {
                    let callee_at = e[..i].rfind(|c: char| !(c.is_alphanumeric() || "_:.".contains(c))).map_or(0, |k| k + 1);
                    let callee = &e[callee_at..i];
                    let wraps = PATH_WRAPPERS
                        .iter()
                        .any(|w| callee.ends_with(w) && (w.starts_with('.') || callee.len() == w.len() || callee[..callee.len() - w.len()].ends_with(':')));
                    if wraps {
                        found.extend(value_at(text, code, from + i + 1, closing(code, from + i), words));
                    }
                }
                depth += 1;
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ if depth == 0 && hits.contains(&i) => found.push(from + i),
            _ => {}
        }
    }
    found.into_iter().min()
}

/// Where, when the bracket at `open` is that of a [`FORMAT_MACROS`] call in the
/// expression that starts at `from`, one of `words` is all that its string holds:
/// `format!("{}", STATE_FILE)` and `format!("{STATE_FILE}")` are the path (issue
/// #205), as `STATE_FILE.to_string()` is.
fn formatted_value(text: &str, code: &str, from: usize, open: usize, words: &[String]) -> Option<usize> {
    let mac = code[from..open].trim_end().strip_suffix('!')?;
    let name = &mac[mac.rfind(|c: char| !(c.is_alphanumeric() || c == '_')).map_or(0, |k| k + 1)..];
    if !FORMAT_MACROS.contains(&name) {
        return None;
    }
    let args = split_top(code, open + 1, closing(code, open));
    let &(a, b) = args.first()?;
    let literal = text[a..b].trim();
    let string = literal.trim_start_matches(['r', '#']).trim_end_matches('#').strip_prefix('"')?.strip_suffix('"')?;
    if !(string.starts_with('{') && string.find('}') == Some(string.len() - 1)) {
        return None;
    }
    let (arg, i, _) = placeholders(literal).into_iter().next()?;
    match placeholder_arg(code, &args[1..], &arg, 0) {
        Some((a, b)) => value_at(text, code, a, b, words),
        None => words.contains(&arg).then(|| a + text[a..b].find(literal).unwrap_or(0) + i),
    }
}

/// Whether the `+` between the operands `left` and `right` (code) adds
/// numbers: one is a number literal or ends in `.len()` or `.count()`, which
/// a string never is, so `STATE_FILE.len() + 1` derives no path.
fn arithmetic(left: &str, right: &str) -> bool {
    [left.trim(), right.trim()].iter().any(|o| o.starts_with(|c: char| c.is_ascii_digit()) || o.ends_with(".len()") || o.ends_with(".count()"))
}

/// The byte offset of the bracket that closes the one at `open` in `code`
/// (a [`code_only`] text), or of its last byte when none does.
fn closing(code: &str, open: usize) -> usize {
    let mut depth = 0usize;
    for (i, c) in code.bytes().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    code.len() - 1
}

/// A byte that can be part of an operand: of a name, a path (`::`), a field
/// or method (`.`), or `?`, `&`, `*`, `!`.
fn operand_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c >= 0x80 || b"_.:?&*!".contains(&c)
}

/// Where the operand that ends before byte `end` of `code` starts: back over
/// names, `.`, `::`, `?`, `&` and whole brackets, and over line breaks before
/// a `.` (a method chain rustfmt split).
fn operand_start(code: &str, end: usize) -> usize {
    let b = code.as_bytes();
    let mut i = end;
    while i > 0 && b[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    while i > 0 {
        let c = b[i - 1];
        if matches!(c, b')' | b']' | b'}') {
            let mut depth = 0usize;
            let mut j = i - 1;
            loop {
                match b[j] {
                    b')' | b']' | b'}' => depth += 1,
                    b'(' | b'[' | b'{' => depth -= 1,
                    _ => {}
                }
                if depth == 0 || j == 0 {
                    break;
                }
                j -= 1;
            }
            i = j;
        } else if operand_byte(c) {
            i -= 1;
        } else if c.is_ascii_whitespace() && b[i] == b'.' {
            while i > 0 && b[i - 1].is_ascii_whitespace() {
                i -= 1;
            }
        } else {
            break;
        }
    }
    i
}

/// The last byte of the operand that starts at or after byte `start` of
/// `code`: over names, `.`, `::`, `?`, `&` and whole brackets.
fn operand_end(code: &str, start: usize) -> usize {
    let b = code.as_bytes();
    let mut i = start;
    while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'=') {
        i += 1;
    }
    let mut last = i.min(b.len() - 1);
    while i < b.len() {
        if matches!(b[i], b'(' | b'[' | b'{') {
            i = closing(code, i);
        } else if !operand_byte(b[i]) {
            break;
        }
        last = i;
        i += 1;
    }
    last
}

/// Whether `c`, next to a placeholder in a format string, leaves its value a
/// word of a message rather than part of a name: whitespace (an escape counts
/// as a space), a quote (`"`, `'`, `` ` ``), a bracket (`(`, `)`, `[`, `]`,
/// `{{`, `}}`, `<`, `>`), `,`, `;`, `!`, `?` or `=` (`path={}`). A `:` and a
/// `.` are weighed apart ([`placeholders`]); any other character glues the
/// value to other text (`{}.prev`, `{}#{}`, `{}~1`).
fn message_char(c: char) -> bool {
    c.is_whitespace() || "\"'`()[]{}<>,;!?=".contains(c)
}

/// Whether `c` may be part of a file name: a `:` between one and a
/// placeholder glues them (`FILE:{}`).
fn name_char(c: char) -> bool {
    c.is_alphanumeric() || "._-~%/@+".contains(c)
}

/// The placeholders of the format string literal `lit` (its source text,
/// quotes included): each one's argument (`""` for the next one, an index or
/// a name), its byte offset in `lit`, and whether it is glued, on either
/// side: right next to another placeholder or to a character that is not a
/// [`message_char`], but for these. A `:` glues it only when a [`name_char`]
/// is on the `:`'s other side (`FILE:{}`, `{}:x`), not a space, the end or
/// another placeholder (`"in {}: ..."`, `"{}:{}: {}"`). A `.` after it glues
/// it unless a space, an escape or the end of the string follows (`"... in
/// {}."`); one before it always does.
fn placeholders(lit: &str) -> Vec<(String, usize, bool)> {
    enum Part {
        Char(char),
        Arg(String, usize),
    }
    let start = lit.find('"').map_or(lit.len(), |i| i + 1);
    let end = lit.rfind('"').filter(|&e| e >= start).unwrap_or(lit.len());
    let raw = lit.starts_with('r');
    let mut parts = Vec::new();
    let mut chars = lit[start..end].char_indices().map(|(i, c)| (start + i, c)).peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if !raw => {
                chars.next();
                parts.push(Part::Char(' '));
            }
            '{' if chars.next_if(|(_, c)| *c == '{').is_some() => parts.push(Part::Char('{')),
            '}' if chars.next_if(|(_, c)| *c == '}').is_some() => parts.push(Part::Char('}')),
            '{' => {
                let spec: String = chars.by_ref().map(|(_, c)| c).take_while(|c| *c != '}').collect();
                parts.push(Part::Arg(spec.split(':').next().unwrap_or_default().trim().to_string(), i));
            }
            c => parts.push(Part::Char(c)),
        }
    }
    let name = |p: Option<&Part>| matches!(p, Some(Part::Char(c)) if name_char(*c));
    // Whether the part next to a placeholder glues it; `beyond` is the part
    // past that one, on the side away from the placeholder.
    let glue = |next: Option<&Part>, beyond: Option<&Part>, after: bool| match next {
        Some(Part::Char(':')) => name(beyond),
        // A `.` that ends the string or comes before a space or an escape
        // ends a sentence ("... in {}."), not a name.
        Some(Part::Char('.')) if after => beyond.is_some() && !matches!(beyond, Some(Part::Char(c)) if c.is_whitespace()),
        Some(Part::Char(c)) => !message_char(*c),
        Some(Part::Arg(..)) => true,
        None => false,
    };
    (0..parts.len())
        .filter_map(|k| match &parts[k] {
            Part::Arg(arg, i) => {
                let before = k.checked_sub(1).is_some_and(|b| glue(parts.get(b), b.checked_sub(1).and_then(|b| parts.get(b)), false));
                Some((arg.clone(), *i, before || glue(parts.get(k + 1), parts.get(k + 2), true)))
            }
            Part::Char(_) => None,
        })
        .collect()
}

/// Where, in the call of the deriving macro `mac` whose brackets are at
/// `open` and `close` (in `text`, and in `code`, its [`code_only`]), a value
/// one of `words` builds is glued to other text: an argument of `concat!`, or
/// one a glued placeholder of the format string takes (an expression, or a
/// name in the string); every one when the format string is not a literal.
fn glued_in_macro(text: &str, code: &str, mac: &str, open: usize, close: usize, words: &[String]) -> Option<usize> {
    let args = split_top(code, open + 1, close);
    let fmt = if mac.starts_with("write") { 1 } else { 0 };
    let literal = args.get(fmt).map(|&(a, b)| text[a..b].trim()).filter(|t| t.starts_with('"') || t.starts_with("r\"") || t.starts_with("r#"));
    let Some(literal) = literal.filter(|_| mac != "concat!") else {
        return args.iter().filter_map(|&(a, b)| value_at(text, code, a, b, words)).min();
    };
    let lit_at = text[args[fmt].0..].find(literal).map_or(0, |i| args[fmt].0 + i);
    let rest = &args[fmt + 1..];
    let mut next = 0;
    let mut at = Vec::new();
    for (arg, i, glued) in placeholders(literal) {
        let n = next;
        next += usize::from(arg.is_empty());
        if !glued {
            continue;
        }
        match placeholder_arg(code, rest, &arg, n) {
            Some((a, b)) => at.extend(value_at(text, code, a, b, words)),
            // A name the string captures.
            None if words.contains(&arg) => at.push(lit_at + i),
            None => {}
        }
    }
    at.into_iter().min()
}

/// The byte range, in `code`, of the value the placeholder `arg` (as
/// [`placeholders`] gives it; the `n`th `{}` of its string) takes among
/// `rest`, the arguments after the format string: a named argument's after
/// its `name =`. `None` when there is none, as for a name the string captures.
fn placeholder_arg(code: &str, rest: &[(usize, usize)], arg: &str, n: usize) -> Option<(usize, usize)> {
    if arg.is_empty() {
        return rest.get(n).copied();
    }
    if let Ok(i) = arg.parse::<usize>() {
        return rest.get(i).copied();
    }
    rest.iter().find_map(|&(a, b)| {
        let value = code[a..b].trim_start().strip_prefix(arg)?.trim_start().strip_prefix('=').filter(|r| !r.starts_with('='))?;
        Some((b - value.len(), b))
    })
}

/// The macros whose string is what their arguments make: when one is the
/// left operand of a `+`, what the `+` adds is glued to the end of its string
/// (`format!("{}", STATE_FILE) + ".bak"`).
const FORMAT_MACROS: &[&str] = &["format", "format_args"];

/// Where, when the operand `code[from..to]` (in `text`, and in `code`, its
/// [`code_only`]) is one call of a [`FORMAT_MACROS`] macro (`&` and a path
/// such as `std::` before it; in `String::from(..)` or before `.to_owned()`
/// or `.to_string()`, which hand it on), and `added` is what the `+` after it
/// adds (`None` when that is not a string literal), the `+` glues one of
/// `words` to other text: the placeholder that ends the format string takes
/// it, as an argument where [`value_at`] finds it or as a name the string
/// captures (`format!("{STATE_FILE}") + ".bak"`), and `added` glues to that
/// placeholder as text in the string would (so `+ ": "` and `+ "\n"` do not).
/// Every argument counts when the format string is not a literal.
fn formatted_at(text: &str, code: &str, from: usize, to: usize, words: &[String], added: Option<&str>) -> Option<usize> {
    let (mut from, mut to) = (from, to);
    loop {
        from += code[from..to].len() - code[from..to].trim_start_matches(|c: char| c.is_whitespace() || c == '&').len();
        to = from + code[from..to].trim_end().len();
        let e = &code[from..to];
        if let Some(inner) = [".to_owned()", ".to_string()"].iter().find_map(|m| e.strip_suffix(m)) {
            to = from + inner.len();
        } else if e.starts_with("String::from(") && closing(code, from + 12) + 1 == to {
            (from, to) = (from + 13, to - 1);
        } else {
            break;
        }
    }
    let bang = code[from..to].find('!')? + from;
    let name = &code[from..bang];
    if !name.chars().all(|c| c.is_alphanumeric() || c == '_' || c == ':') || !FORMAT_MACROS.contains(&name.rsplit("::").next().unwrap_or_default()) {
        return None;
    }
    let open = bang + 1 + (code[bang + 1..].len() - code[bang + 1..].trim_start().len());
    if !code[open..].starts_with(['(', '[', '{']) || closing(code, open) + 1 != to {
        return None;
    }
    let args = split_top(code, open + 1, closing(code, open));
    let literal = args.first().map(|&(a, b)| text[a..b].trim()).filter(|t| t.starts_with('"') || t.starts_with("r\"") || t.starts_with("r#"));
    let Some(literal) = literal else {
        return args.iter().filter_map(|&(a, b)| value_at(text, code, a, b, words)).min();
    };
    let lit_at = text[args[0].0..].find(literal).map_or(0, |i| args[0].0 + i);
    let close = literal.rfind('"')?;
    let all = placeholders(literal);
    let (arg, i, _) = all.last().filter(|(_, i, _)| literal[*i..].find('}').is_some_and(|e| i + e + 1 == close))?;
    let glued = match added {
        Some(add) => {
            let joined = format!("{}{}", &literal[..close], &add[add.find('"')? + 1..]);
            placeholders(&joined).iter().find(|(_, j, _)| j == i).is_some_and(|(_, _, g)| *g)
        }
        None => true,
    };
    if !glued {
        return None;
    }
    let n = all.iter().filter(|(a, _, _)| a.is_empty()).count() - usize::from(arg.is_empty());
    match placeholder_arg(code, &args[1..], arg, n) {
        Some((a, b)) => value_at(text, code, a, b, words),
        None => words.contains(arg).then_some(lit_at + i),
    }
}

/// The lines of non-test code under `src` (as [`state_paths_outside_their_module`]
/// reads it) that derive a path from one `items` builds (the path items of
/// state_paths.rs, or a name one is imported as): an item glued to other
/// text by one of [`DERIVING_MACROS`] ([`glued_in_macro`]: `{}.prev`, not a
/// message's `in {}: ...`), or an item that is the receiver or an argument
/// of one of [`DERIVING_CALLS`], or either side of a `+` ([`value_at`] says
/// when it is the value, not passed along), or in a [`FORMAT_MACROS`] call on
/// the left of one ([`formatted_at`]). As `file:line: text`, at the item.
fn state_paths_derived_outside_their_module(src: &Path, items: &[String]) -> Vec<String> {
    let mut files = Vec::new();
    rust_files(src, &mut files);
    files.sort();
    let mut found = Vec::new();
    for file in files {
        let name = file.strip_prefix(src).unwrap().to_string_lossy().replace('\\', "/");
        if name == "state_paths.rs" || name.ends_with("tests.rs") {
            continue;
        }
        let text = non_test_code(&std::fs::read_to_string(&file).unwrap());
        let code = code_only(&text);
        // `use crate::state_paths::{rsop_file as file}` makes `file` one too.
        let mut words: Vec<String> = items.to_vec();
        for item in items {
            for i in word_at(&code, item) {
                let mut after = code[i + item.len()..].split_whitespace();
                if let (Some("as"), Some(alias)) = (after.next(), after.next()) {
                    // Only a name: `STATE_FILE as &str` is a cast, and an
                    // empty word would be found everywhere.
                    let alias: String = alias.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                    if alias.starts_with(|c: char| c.is_alphabetic() || c == '_') && alias != "_" {
                        words.push(alias);
                    }
                }
            }
        }
        let value = |from: usize, to: usize| value_at(&text, &code, from, to, &words);
        let mut at = BTreeSet::new();
        for mac in DERIVING_MACROS {
            for start in word_at(&code, mac.trim_end_matches('!')).into_iter().filter(|&i| code[i..].starts_with(mac)) {
                let open = start + mac.len() + code[start + mac.len()..].len() - code[start + mac.len()..].trim_start().len();
                if !code[open..].starts_with(['(', '[', '{']) {
                    continue;
                }
                at.extend(glued_in_macro(&text, &code, mac, open, closing(&code, open), &words));
            }
        }
        for call in DERIVING_CALLS {
            for (i, _) in code.match_indices(&format!("{call}(")) {
                let open = i + call.len();
                let mut args = split_top(&code, open + 1, closing(&code, open));
                let receiver = if code[..i].ends_with('.') {
                    Some((operand_start(&code, i - 1), i - 1))
                } else if code[..i].ends_with("::") {
                    (!ARGUMENTS_ONLY.contains(call)).then(|| args.remove(0))
                } else {
                    continue;
                };
                if !ARGUMENTS_ONLY.contains(call) {
                    at.extend(receiver.and_then(|(a, b)| value(a, b)));
                }
                if !RECEIVER_ONLY.contains(call) {
                    at.extend(args.iter().filter_map(|&(a, b)| value(a, b)).min());
                }
            }
        }
        for (i, _) in code.match_indices('+') {
            let (from, to) = (operand_start(&code, i), operand_end(&code, i + 1));
            let right = i + 1 + (code[i + 1..=to].len() - code[i + 1..=to].trim_start_matches(|c: char| c == '=' || c.is_whitespace()).len());
            if !arithmetic(&code[from..i], &code[right..=to]) {
                // What the `+` adds, when it is a string literal.
                let j = i + 1 + (text[i + 1..].len() - text[i + 1..].trim_start().len());
                let added = (j < text.len() && text[j..].starts_with(['"', 'r'])).then(|| token_end(&text, j)).flatten().map(|e| &text[j..=e]);
                let formatted = formatted_at(&text, &code, from, i, &words, added);
                at.extend(value(from, i).into_iter().chain(formatted).chain(value(right, to + 1)).min());
            }
        }
        let lines: Vec<&str> = text.lines().collect();
        let mut reported = BTreeSet::new();
        for i in at {
            let n = text[..i].matches('\n').count();
            if reported.insert(n) {
                found.push(format!("{name}:{}: {}", n + 1, lines[n].trim()));
            }
        }
    }
    found
}

/// Issue #159: every path under `/var/lib/lgp` is built in `state_paths.rs`,
/// where [`crate::state_paths::DOCUMENTED`] lists it. A plain search, so no
/// form of a macro, a join or a format string elsewhere escapes it. Issue
/// #175: so is every path derived from one it builds (a suffix, a name next
/// to it or in it). REV-state-paths-derived-1 AC3 (#195): the tree passes
/// with the wider glue rule and `format!` on the left of `+`, with no allow
/// entry.
#[test]
fn compat_doc_state_paths_are_built_in_one_place() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let outside = state_paths_outside_their_module(&src);
    assert!(
        outside.is_empty(),
        "build each path under /var/lib/lgp in state_paths.rs, with its DOCUMENTED entry, and use it from there:\n{}",
        outside.join("\n")
    );
    let items = crate::state_paths::tests::path_items();
    for item in ["STATE_FILE", "rsop_file", "user_scripts", "manifest_file", "script_file", "gpp_backup", "backup_names", "ccache_uri"] {
        assert!(items.iter().any(|i| i == item), "{item} is not among the path items: {items:?}");
    }
    let derived = state_paths_derived_outside_their_module(&src, &items);
    assert!(
        derived.is_empty(),
        "build a path derived from a state_paths.rs path there too, with its DOCUMENTED entry, and use it from there:\n{}",
        derived.join("\n")
    );
}

/// REV-state-paths-1 AC1: each way of deriving a path from a state_paths.rs
/// item is found outside the module, the reviewer's probe of issue #175 first;
/// using an item as it is, test code and the module itself are not.
/// REV-state-paths-derived-1 (#195) AC1: `FILE:{}` and `#`-glued names are
/// found; AC2: so is `format!(..)` on the left of a `+`; AC3: a message's
/// punctuation is not.
#[test]
fn compat_doc_state_paths_derived_are_found() {
    let items: Vec<String> = ["STATE_FILE", "rsop_file", "user_scripts", "manifest_file", "WATCH_CCACHE"].map(String::from).to_vec();
    let dir = std::env::temp_dir().join(format!("lgp-state-paths-derived-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("cse")).unwrap();
    let derived = [
        // The probe of issue #175, in rsop::save.
        "    let _ = std::fs::copy(sys.path(rsop_file(key)), sys.path(format!(\"{}.prev\", rsop_file(key))));",
        "    let p = format!(\"{STATE_FILE}.bak\");",
        "    let p = format!(\"{STATE_FILE:?}.bak\");",
        "    let p = format_args!(\"{}.bak\", crate::state_paths::STATE_FILE);",
        "    let _ = write!(out, \"{}.x\", STATE_FILE);",
        "    let _ = writeln!(out, \"{}/x\", dir.manifest_file());",
        "    let p = concat!(\"x\", STATE_FILE);",
        "    let p = Path::new(STATE_FILE).with_extension(\"bak\");",
        "    let p = sys.path(rsop_file(key)?).with_file_name(\"summary.json\");",
        "    let p = Path::new(&rsop_file(key)?).join(\"x\");",
        "    let p = rsop_file(key)? + \".prev\";",
        "    let p = String::from(\".prev\") + &rsop_file(key)?;",
        "    s.push_str(&dir.manifest_file());",
        "    p.set_extension(\"old\"); let q = PathBuf::from(STATE_FILE).set_file_name(\"x\");",
        "    let p = format!(\n        \"{}.prev\",\n        rsop_file(key)\n    );",
        "    let p = format!(\"{}.prev\", file(key));",
        "    let p = format!(\"{}{}\", STATE_FILE, \".bak\");",
        "    let p = format!(\"{0}~{1}\", n, STATE_FILE);",
        "    let p = format!(\"{f}.bak\", f = STATE_FILE);",
        "    let p = format!(r\"{}%x\", rsop_file(key));",
        "    let p = format!(some_format(), STATE_FILE);",
        "    let p = Path::new(STATE_FILE)\n        .parent()\n        .unwrap()\n        .join(\"x\");",
        "    let p = [\"a\", STATE_FILE].join(\"\");",
        "    let p = base.join(rsop_file(key)?);",
        "    let mut p = String::new(); p += STATE_FILE;",
        "    let p = [STATE_FILE, \".bak\"].concat();",
        "    let p = rsop_file(key)?.replace(\".json\", \".old\");",
        "    p.insert_str(0, STATE_FILE);",
        "    p.extend([STATE_FILE, \".bak\"]);",
        "    let p = Path::join(Path::new(STATE_FILE), \"x\");",
        "    let p = PathBuf::from_iter([STATE_FILE, \"x\"]);",
        "    let p = format!(\"{}.bak \", STATE_FILE);",
        // REV-state-paths-derived-1 AC1 (#195): ad/mod.rs's ccache name before
        // #175, and other separators that glue a placeholder ...
        "    let ccache = format!(\"FILE:{}\", sys.path(WATCH_CCACHE).display());",
        "    let p = format!(\"{}#{}\", STATE_FILE, n);",
        "    let p = format!(\"#{}\", rsop_file(key)?);",
        "    let p = format!(\"see FILE:{STATE_FILE}\");",
        "    let p = format!(\"{}:x\", dir.manifest_file());",
        // ... and, AC2, a format! on the left of a `+`, the argument or capture
        // that ends its string, also handed on by `.to_owned()`, `.to_string()`
        // or `String::from`, and glued to what is added or to a value.
        "    let p = format!(\"{}\", STATE_FILE) + \".bak\";",
        "    let p = format!(\"{STATE_FILE}\") + \".bak\";",
        "    let p = std::format!(\"{f}\", f = rsop_file(key)?) + \".prev\";",
        "    let p = format!(\"in {}\", STATE_FILE)\n        + \".bak\";",
        "    let p = format!(\"{}\", STATE_FILE).to_owned() + \".bak\";",
        "    let p = format!(\"{STATE_FILE}\").to_string() + \"~1\";",
        "    let p = String::from(format!(\"{}\", rsop_file(key)?)) + \".prev\";",
        "    let p = format!(\"{}\", STATE_FILE) + &suffix;",
        // #205: a format! that is only the path, as a receiver or an argument.
        "    let p = format!(\"{STATE_FILE}\").replace(\".json\", \".old\");",
        "    let p = Path::new(&format!(\"{}\", STATE_FILE)).with_extension(\"bak\");",
        "    let p = base.join(std::format!(\"{f}\", f = rsop_file(key)?));",
        "    s.push_str(&format!(r\"{0}\", dir.manifest_file()));",
        "    let p = [format!(\"{STATE_FILE}\"), \".bak\".into()].concat();",
        "    let p = format!(\"{}.bak\", format_args!(\"{}\", STATE_FILE));",
    ];
    let mut source = String::from("use crate::state_paths::{rsop_file as file, STATE_FILE};\nfn f() {\n");
    let mut want = Vec::new();
    for d in derived {
        let line = source.lines().count() + 1;
        let text = d.lines().find(|l| ["STATE_FILE", "rsop_file", "manifest_file", "file(", "WATCH_CCACHE"].iter().any(|w| l.contains(w))).unwrap().trim();
        assert!(d.lines().filter(|l| l.trim() == text).count() == 1);
        want.push(format!("cse/new.rs:{}: {text}", line + d.lines().position(|l| l.trim() == text).unwrap()));
        source.push_str(d);
        source.push('\n');
    }
    // Used as they are, named in a message, or in test code: not derived.
    source.push_str(concat!(
        "    sys.write_file(rsop_file(key)?, b\"{}\", 0o644)?;\n",
        "    let f = rsop_file(key)?;\n",
        "    let m = format!(\"corrupt {f}: see rsop_file\");\n",
        "    let m = format!(\"corrupt {STATE_FILE}: remove it\");\n",
        "    let m = format!(\"{STATE_FILE} is gone\");\n",
        "    let m = format!(\"in {} ({}): kept\\n{}\", STATE_FILE, rsop_file(key)?, x.join(\", \"));\n",
        "    let _ = write!(f, \"the record \\\"{}\\\" in {STATE_FILE} ({})\", id, why);\n",
        "    let m = format!(\"{0}.{1} from {2}\", a, b, STATE_FILE);\n",
        "    // format!(\"{}.x\", STATE_FILE)\n",
        "    let n = a + 1;\n",
        "    let m = format!(\"{} and {}\", lines.join(\", \"), STATE_FILE);\n",
        "    warn(STATE_FILE, x + 1, names.join(\",\"));\n",
        "    let m = format!(\"cannot read {STATE_FILE}.\");\n",
        "    let m = format!(\"cannot read {}. Remove it\", STATE_FILE);\n",
        "    let n = STATE_FILE.len() + 1;\n",
        "    let n = 2 + rsop_file(key)?.len();\n",
        "    let s = STATE_FILE as &str;\n",
        "    let j = names.join(\",\") + &other;\n",
        "    let joined = list.joined(STATE_FILE);\n",
        "    out.extend(load(sys, &rsop_file(key)?)?);\n",
        "    paths.extend([STATE_FILE, WATCH_CCACHE]);\n",
        "    let set = HashSet::from_iter([STATE_FILE, PENDING_BEFORE]);\n",
        "    let old = std::mem::replace(&mut x, STATE_FILE.to_string());\n",
        "    let old = slot.replace(STATE_FILE);\n",
        "    let old = Option::replace(&mut slot, STATE_FILE);\n",
        "    let m = e.to_string().replace(STATE_FILE, \"\u{2026}\");\n",
        "    let all = [vec![STATE_FILE], others].concat();\n",
        "    let r = thread::spawn(move || load(STATE_FILE)).join();\n",
        "    let m = format!(\"{}.bak\", load(STATE_FILE));\n",
        "    let m = msg + &describe(STATE_FILE);\n",
        // AC3 (#195): a message's punctuation is no glue, nor is a format! on the right of a `+`.
        "    let m = format!(\"in {STATE_FILE}:\\n{}\", e);\n",
        "    let m = format!(\"({STATE_FILE}) '{}', `{}`; [{}]! {{{}}}?\", WATCH_CCACHE, STATE_FILE, rsop_file(key)?, STATE_FILE);\n",
        "    let m = format!(\"\\\"{}\\\": {}, {}\", STATE_FILE, a, b);\n",
        "    let m = msg + &format!(\"in {}\", STATE_FILE);\n",
        "    let m = format!(\"{}\", a) + &format!(\"{STATE_FILE} is gone\");\n",
        "    let m = format!(\"{}:{}: {}\", STATE_FILE, line, why);\n",
        "    let m = format!(\"<{}> path={} {}={}\", STATE_FILE, rsop_file(key)?, STATE_FILE, v);\n",
        // #205: nor is a message a path, whatever is done with it.
        "    let m = format!(\"in {STATE_FILE}\").replace('x', \"y\");\n",
        "    s.push_str(&format!(\"{STATE_FILE} is gone\"));\n",
        "    s.push_str(&format!(\"{}: {}\", STATE_FILE, e));\n",
        "    let m = format!(\"{}\", a).replace(\"x\", STATE_FILE);\n",
        // A `+` after a message adds to its last word, not to a path in it.
        "    let m = format!(\"in {STATE_FILE}: {e}\") + \"\\n\";\n",
        "    let m = format!(\"{}: {}\", STATE_FILE, e) + \"; retry\";\n",
        "    let m = format!(\"cannot read {}\", STATE_FILE) + \": \" + e;\n",
        "    let m = format!(\"{file}\", file = x) + \".bak\";\n",
        "}\n#[cfg(test)]\nmod tests {\n    const T: &str = format!(\"{}.t\", STATE_FILE);\n}\n",
    ));
    std::fs::write(dir.join("cse/new.rs"), &source).unwrap();
    std::fs::write(dir.join("state_paths.rs"), "pub fn rsop_file(key: &str) -> String { format!(\"{RSOP_DIR}/{key}.json\") + \"\" }\n").unwrap();
    std::fs::write(dir.join("x_tests.rs"), "fn t() { let _ = format!(\"{}.t\", STATE_FILE); }\n").unwrap();
    let found = state_paths_derived_outside_their_module(&dir, &items);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, want, "{source}");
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

/// REV-state-paths-1 AC4: section 5 says that a file there is written through
/// a temporary dot-file next to it, which a crash can leave and which is safe
/// to delete, without naming its format (task atomic-write-temp-names may
/// change it).
#[test]
fn compat_doc_state_paths_ac4_name_the_temporary_dot_file() {
    let state = section("## 5. Files and paths");
    let text = state.split("\n\n").find(|p| p.contains("temporary dot-file")).expect("section 5 does not describe the temporary dot-file");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    // The exceptions too: what lgp writes there without one (state.rs's
    // create_backup at a new name, set_aside's hard link, kinit's caches).
    for says in [
        "in the same folder",
        "renamed over",
        "A crash can leave",
        "safe to delete",
        "originals in `backup/` and `backup/gpp/`",
        "`kept/`, a hard link",
        "`kinit` writes",
    ] {
        assert!(text.contains(says), "the temporary dot-file paragraph does not say {says:?}: {text}");
    }
    assert!(!text.contains("lgp-tmp"), "the paragraph names the temporary file's format: {text}");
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

/// The last cell of `p`'s section-1 row: each element's value name with its
/// type, an enum with its values.
fn elements_cell(p: &Policy) -> String {
    let element = |e: &Element| {
        let kind = match e {
            Element::Boolean { .. } => "boolean".to_owned(),
            Element::Decimal { .. } => "decimal".to_owned(),
            Element::Text { .. } => "text".to_owned(),
            Element::MultiText { .. } => "multitext".to_owned(),
            Element::List { explicit_value: false, .. } => "list".to_owned(),
            Element::List { explicit_value: true, .. } => "list, name/value".to_owned(),
            Element::Enum { items, .. } => format!("enum: {}", items.iter().map(|i| format!("`{}`", i.value)).collect::<Vec<_>>().join(", ")),
        };
        format!("`{}` ({kind})", Definitions::element_value_name(p, e))
    };
    match p.elements.as_slice() {
        [] => "none".to_owned(),
        all => all.iter().map(element).collect::<Vec<_>>().join("<br>"),
    }
}

/// The policies whose row in `doc` does not end with [`elements_cell`]. The whole
/// cell is compared: a value of another element of the row hides nothing (issue #161).
fn elements_mismatches(policies: &[Policy], doc: &str) -> Vec<String> {
    let differs = |p: &&Policy| !row_in(doc, &p.id).is_some_and(|r| r.trim_end().ends_with(&format!(" | {} |", elements_cell(p))));
    policies.iter().filter(differs).map(|p| format!("{}: the last cell should be {}", p.id, elements_cell(p))).collect()
}

#[test]
fn compat_doc_ac1_names_every_policy_element_and_enum_value() {
    let policies = &Definitions::builtin().policies;
    let wrong = elements_mismatches(policies, DOC);
    assert!(wrong.is_empty(), "docs/COMPATIBILITY.md section 1 differs from policies/linux.yaml: {wrong:#?}");
    // `no` is a value of two elements of one row: missing from one, it is found.
    let shared =
        policies.iter().find(|p| p.elements.iter().filter(|e| matches!(e, Element::Enum { items, .. } if items.iter().any(|i| i.value == "no"))).count() == 2);
    let p = shared.expect("a policy with two enums that share a value");
    let cell = elements_cell(p);
    let doc = DOC.replace(&cell, &cell.replacen(", `no`)", ")", 1));
    assert_eq!(elements_mismatches(policies, &doc).len(), 1);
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
