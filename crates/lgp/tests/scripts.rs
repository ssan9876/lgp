//! REV-user-cmd-1 (#145), through the real `lgp` process: a program a startup
//! script leaves running with its output open keeps running after `lgp scripts
//! startup` has exited, writing to the end. Before, lgp stopped reading its
//! output and exited, and the program died of SIGPIPE at its next write.

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_program_a_startup_script_leaves_writing_outlives_lgp() {
    let root = tempfile::tempdir().unwrap();
    let mark = root.path().join("MARK");
    let dir = root.path().join("var/lib/lgp/scripts/machine");
    std::fs::create_dir_all(dir.join("Startup")).unwrap();
    let script = dir.join("Startup/001-agent.sh");
    let body = format!(
        "#!/bin/sh\n(i=0; while [ $i -lt 6 ]; do echo tick $i >> '{}'; echo out $i; echo err $i >&2; i=$((i+1)); sleep 1; done) &\necho started\n",
        mark.display()
    );
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let item = r#"{"path": "/var/lib/lgp/scripts/machine/Startup/001-agent.sh", "parameters": "", "gpo": "Test", "shebang": true}"#;
    std::fs::write(dir.join("manifest.json"), format!(r#"{{"phases": {{"Startup": [{item}]}}}}"#)).unwrap();

    let t0 = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_lgp"))
        .args(["--root", root.path().to_str().unwrap(), "scripts", "startup"])
        .stdin(Stdio::null())
        .env_remove("RUST_LOG")
        .output()
        .expect("run lgp");
    let took = t0.elapsed();
    assert!(out.status.success(), "{out:?}");
    // The script ends at once; lgp reads the output 2 s more, then exits.
    assert!(took < Duration::from_secs(6), "lgp took {took:?}");

    let ticks = || std::fs::read_to_string(&mark).unwrap_or_default().lines().count();
    let t0 = Instant::now();
    while ticks() < 6 && t0.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(ticks(), 6, "the script's program died after lgp exited");
}
