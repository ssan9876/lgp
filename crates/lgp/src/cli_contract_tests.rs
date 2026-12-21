//! Task iface-cli-contract: the command line as a tested contract.
//!
//! AC1: every exit code comes from `Exit` (crates/lgp/src/exit.rs); a scan
//! fails on a `process::exit` or a numeric `exit(` anywhere else. AC2: the
//! `--help` of `lgp` and of every visible subcommand matches its golden file in
//! crates/lgp/tests/cli/, so removing or renaming a flag fails here. A
//! deliberate change rewrites the golden files: `LGP_BLESS=1 cargo test -p lgp
//! cli_contract`, then review the diff.

use crate::compat_doc_tests::{non_test_code, rust_files};
use crate::{Cli, Exit};
use clap::{CommandFactory, Parser};
use std::path::{Path, PathBuf};

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cli")
}

/// What `lgp <args> --help` prints (clap renders the same text for the
/// binary, which prints it with colour when standard output is a terminal).
fn help(args: &[&str]) -> String {
    let argv = [&["lgp"][..], args, &["--help"]].concat();
    let e = Cli::try_parse_from(argv.iter().copied()).err().unwrap_or_else(|| panic!("{argv:?} did not print help"));
    assert_eq!(e.kind(), clap::error::ErrorKind::DisplayHelp, "{argv:?}");
    assert_eq!(Exit::of_parse_error(&e), Exit::Success, "{argv:?}");
    e.render().to_string()
}

/// `lgp` and every subcommand an admin sees (the hidden ones are run by units
/// and PAM; docs/COMPATIBILITY.md and its test cover their arguments).
fn visible() -> Vec<(String, Vec<String>)> {
    let mut out = vec![("lgp".to_owned(), vec![])];
    for sub in Cli::command().get_subcommands().filter(|s| !s.is_hide_set()) {
        out.push((format!("lgp-{}", sub.get_name()), vec![sub.get_name().to_owned()]));
    }
    out
}

#[test]
fn cli_contract_ac2_help_of_every_visible_subcommand_matches_its_golden_file() {
    let bless = std::env::var_os("LGP_BLESS").is_some();
    let dir = golden_dir();
    let mut failed = Vec::new();
    let expected: Vec<String> = visible().iter().map(|(name, _)| format!("{name}.help")).collect();
    for (name, args) in visible() {
        let path = dir.join(format!("{name}.help"));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let now = help(&args);
        if bless {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &now).unwrap();
            continue;
        }
        let golden = std::fs::read_to_string(&path).map(|g| g.replace("\r\n", "\n")).unwrap_or_default();
        if golden != now {
            let line = golden.lines().zip(now.lines()).position(|(a, b)| a != b).unwrap_or(golden.lines().count().min(now.lines().count()));
            failed.push(format!(
                "{}: differs from line {}\n  golden: {:?}\n  now:    {:?}",
                path.display(),
                line + 1,
                golden.lines().nth(line).unwrap_or("<end>"),
                now.lines().nth(line).unwrap_or("<end>")
            ));
        }
    }
    // A golden file with no subcommand: one was removed or renamed.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        if name.ends_with(".help") && !expected.contains(&name) {
            failed.push(format!("{}: no visible subcommand prints this any more", dir.join(&name).display()));
        }
    }
    assert!(
        failed.is_empty(),
        "the command line changed. A flag or subcommand removed or renamed breaks scripts (docs/COMPATIBILITY.md, Semver rules); \
         if the change is deliberate, rerun with LGP_BLESS=1, review the golden diff and add a CHANGELOG entry.\n{}",
        failed.join("\n")
    );
}

#[test]
fn cli_contract_ac2_every_flag_is_in_its_golden_file() {
    // The golden comparison above would catch this too; this names the flag.
    let dir = golden_dir();
    let mut missing = Vec::new();
    let cli = Cli::command();
    for sub in cli.get_subcommands().filter(|s| !s.is_hide_set()) {
        let golden = std::fs::read_to_string(dir.join(format!("lgp-{}.help", sub.get_name()))).unwrap_or_default();
        for a in sub.get_arguments().chain(cli.get_arguments()).filter(|a| !a.is_hide_set()) {
            let shown = match (a.get_long(), a.is_positional()) {
                (Some(l), _) => format!("--{l}"),
                (None, true) => format!("<{}>", a.get_id().as_str().to_uppercase()),
                (None, false) => continue,
            };
            if !golden.contains(&shown) {
                missing.push(format!("lgp {} {shown}", sub.get_name()));
            }
        }
    }
    assert!(missing.is_empty(), "golden help lacks: {missing:?}");
}

/// The parser's exits, routed through `Exit`, are the codes clap itself used
/// before (0 for help and version, 2 for a usage error).
#[test]
fn cli_contract_ac1_parse_errors_exit_with_clap_codes() {
    let cases: [(&[&str], Exit); 9] = [
        (&["lgp", "--help"], Exit::Success),
        (&["lgp", "-h"], Exit::Success),
        (&["lgp", "--version"], Exit::Success),
        (&["lgp", "result", "--help"], Exit::Success),
        (&["lgp"], Exit::Usage),
        (&["lgp", "bogus"], Exit::Usage),
        (&["lgp", "update", "--bogus"], Exit::Usage),
        (&["lgp", "join"], Exit::Usage),
        (&["lgp", "result", "--json", "--html", "-"], Exit::Usage),
    ];
    for (argv, want) in cases {
        let e = Cli::try_parse_from(argv).err().unwrap_or_else(|| panic!("{argv:?} parsed"));
        let exit = Exit::of_parse_error(&e);
        assert_eq!(exit, want, "{argv:?}");
        assert_eq!(exit.code(), e.exit_code(), "{argv:?}: clap's own code");
    }
    assert_eq!((Exit::Success.code(), Exit::Failed.code(), Exit::RefreshErrors.code(), Exit::Usage.code()), (0, 1, 1, 2));
    // join-leave-sighup: a shell's codes for the signals (128 + n).
    assert_eq!((Exit::Interrupted.code(), Exit::Terminated.code()), (130, 143));
}

/// Each place in `code` that picks an exit code itself.
fn bare_exits(code: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let l = line.trim();
        if l.starts_with("//") {
            continue;
        }
        let numeric = line.match_indices("exit(").any(|(i, _)| line[i + 5..].trim_start().starts_with(|c: char| c.is_ascii_digit() || c == '-'));
        if numeric || line.contains("process::exit") || line.contains("ExitCode") {
            found.push(format!("{}: {l}", n + 1));
        }
    }
    found
}

#[test]
fn cli_contract_ac1_scan_finds_bare_exit_codes() {
    for bad in ["std::process::exit(1);", "process::exit(code)", "exit( 2 )", "libc::exit(-1)", "return ExitCode::from(3);"] {
        assert_eq!(bare_exits(bad).len(), 1, "{bad}");
    }
    for fine in ["Exit::Failed.exit()", "exit.exit(),", "// std::process::exit(1)", "let exit = Exit::Usage;"] {
        assert!(bare_exits(fine).is_empty(), "{fine}");
    }
    // A `mod tests;` at the top of a file (cse/updates.rs) hides none of the code after it.
    let top = "#[cfg(test)]\nmod tests;\n\nfn main() {\n    std::process::exit(1);\n}\n";
    assert_eq!(bare_exits(&non_test_code(top)), ["5: std::process::exit(1);"]);
    // An inline test module is skipped to its closing brace, past braces in strings,
    // characters and comments; the code after it is scanned.
    let inline = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {\n        let _ = (\"}\", '}', r#\"}\"#); // }\n        std::process::exit(3);\n    }\n}\nfn b() { std::process::exit(2) }\n";
    assert_eq!(bare_exits(&non_test_code(inline)), ["9: fn b() { std::process::exit(2) }"]);
}

#[test]
fn cli_contract_ac1_every_exit_code_comes_from_exit_rs() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for c in std::fs::read_dir(crates).unwrap() {
        let src = c.unwrap().path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let mut found = Vec::new();
    let mut in_exit_rs = 0;
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        // Test code may exit as it likes; it never runs in the binary.
        if name.ends_with("tests.rs") {
            continue;
        }
        let hits = bare_exits(&non_test_code(&std::fs::read_to_string(&file).unwrap()));
        if file.ends_with("lgp/src/exit.rs") {
            in_exit_rs = hits.len();
        } else {
            found.extend(hits.into_iter().map(|h| format!("{}:{h}", file.display())));
        }
    }
    // The scan must see exit.rs's own `process::exit`, or it would pass on nothing.
    assert_eq!(in_exit_rs, 1, "the scan no longer finds the process::exit in crates/lgp/src/exit.rs");
    assert!(found.is_empty(), "exit codes picked outside crates/lgp/src/exit.rs; use an `Exit`:\n{}", found.join("\n"));
}
