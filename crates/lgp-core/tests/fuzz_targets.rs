//! The fuzz/ crate (nightly, outside the workspace) is not built by `cargo test`;
//! these checks keep it and its CI job in step with lgp-core's parsers.

use std::fs;
use std::path::PathBuf;

fn repo(path: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Each target and the lgp-core entry point it must call.
const TARGETS: &[(&str, &[&str])] = &[
    ("regpol", &["regpol::parse(", "regpol::write("]),
    ("inf", &["Inf::from_bytes(", "Inf::parse("]),
    ("gpp", &["gpp::parse("]),
    ("gpp_xml", &["xml::parse("]),
    ("secdesc", &["secdesc::can_apply_group_policy(", "secdesc::guid_to_bytes("]),
    ("sid", &["Sid::from_bytes(", "parse::<Sid>()"]),
    ("certblob", &["certblob::parse("]),
    ("inifile", &["Ini::from_bytes(", "inifile::scripts_in("]),
    ("gplink", &["gplink::parse_gplink(", "gpo::wmi_filter_id("]),
    ("wmi", &["wmi::parse_parm2(", "wmi::evaluate_query("]),
    ("dn", &["dn::split_dn(", "dn::ou_chain("]),
];

/// AC1: one cargo-fuzz target per parser of SYSVOL and AD data, each calling it.
#[test]
fn ac1_one_fuzz_target_per_parser() {
    let manifest = repo("fuzz/Cargo.toml");
    let bins: Vec<&str> = manifest.lines().filter_map(|l| l.strip_prefix("name = \"")?.strip_suffix('"')).filter(|n| *n != "lgp-fuzz").collect();
    let want: Vec<&str> = TARGETS.iter().map(|(t, _)| *t).collect();
    assert_eq!(bins, want, "fuzz/Cargo.toml [[bin]] targets");
    for (target, calls) in TARGETS {
        assert!(manifest.contains(&format!("path = \"fuzz_targets/{target}.rs\"")), "{target}: path in fuzz/Cargo.toml");
        let src = repo(&format!("fuzz/fuzz_targets/{target}.rs"));
        assert!(src.contains("fuzz_target!"), "{target} is not a fuzz target");
        for call in *calls {
            assert!(src.contains(call), "fuzz target {target} does not call {call}");
        }
    }
    let workspace = repo("Cargo.toml");
    assert!(workspace.contains("exclude = [\"fuzz\"]"), "the stable workspace must not build the nightly fuzz crate");
}

/// AC2: fuzz/run.sh runs each target for a given time, seeded (fixtures or
/// fuzz/seeds), and stops on a crash, a hang or running out of memory. The
/// 10-minute runs are logged in the fuzz stream's notes.
#[test]
fn ac2_run_script_seeds_and_times_every_target() {
    let run = repo("fuzz/run.sh");
    assert!(run.contains("-max_total_time=\"$seconds\""));
    assert!(run.contains("-timeout="), "a hang must fail the run");
    assert!(run.contains("set -eu"), "a crash in one target must fail the run");
    // Case arms such as `regpol | certblob) seeds=$fixtures/certs ;;`.
    let fixture_seeded: Vec<&str> = run.lines().filter_map(|l| l.split_once(") seeds=$fixtures")).flat_map(|(arm, _)| arm.split('|').map(str::trim)).collect();
    for (target, _) in TARGETS {
        let seeded_from_fixtures = fixture_seeded.contains(target);
        let own_seeds = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds").join(target).is_dir();
        assert!(seeded_from_fixtures || own_seeds, "fuzz target {target} has no seeds");
    }
}

/// AC3: every crash the fuzz targets found keeps a `fuzz_regression_*` test in
/// the parser's own test module (they run in `cargo test`, no fuzz dependency).
#[test]
fn ac3_found_crashes_keep_their_regression_tests() {
    for (file, test) in [
        ("secdesc.rs", "fn fuzz_regression_guid_with_non_ascii_text()"),
        ("wmi.rs", "fn fuzz_regression_like_with_many_wildcards_is_fast()"),
        ("wmi.rs", "fn fuzz_regression_deep_nesting_is_an_error()"),
        ("inifile.rs", "fn fuzz_regression_many_scripts_are_listed_fast()"),
    ] {
        let src = repo(&format!("crates/lgp-core/src/{file}"));
        let tests = src.split_once("#[cfg(test)]").map_or("", |(_, t)| t);
        assert!(tests.contains(test), "{file} lost {test}");
    }
}

/// AC4: a CI job runs every target for 60 s weekly and on pull requests that
/// touch crates/lgp-core, in a workflow of its own (not one of CI's required checks).
#[test]
fn ac4_ci_fuzz_job_is_weekly_and_on_lgp_core_prs() {
    let wf = repo(".github/workflows/fuzz.yml");
    assert!(wf.contains("schedule:") && wf.contains("- cron: \"17 4 * * 1\""), "weekly schedule");
    assert!(wf.contains("pull_request:") && wf.contains("- \"crates/lgp-core/**\""), "on PRs touching crates/lgp-core");
    assert!(wf.contains("run: fuzz/run.sh 60"), "every target for 60 s");
    assert!(wf.contains("name: fuzz (60 s per target)"));
    assert!(!repo(".github/workflows/ci.yml").contains("fuzz"), "the fuzz job stays out of the CI workflow and its required checks");
}
