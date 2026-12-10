//! Security template fixtures.
//!
//! `fixtures/inf/GptTmpl.inf` is hand-written to the format GPMC (Windows Server
//! 2025) saves Computer Configuration > Windows Settings > Security Settings in:
//! UTF-16LE with a byte order mark, CRLF, `[Unicode]` first and `[Version]` last,
//! `key = value` with blanks except in those two sections. Save a real one from
//! SYSVOL (`<GPO>\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`) and compare.

use lgp_core::inf::{merge, Inf};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/inf/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn gpmc_gpttmpl_inf_parses_into_every_section() {
    let bytes = fixture("GptTmpl.inf");
    assert_eq!(&bytes[..4], &[0xFF, 0xFE, b'[', 0], "UTF-16LE with a byte order mark");
    assert!(bytes.windows(4).any(|w| w == [b'\r', 0, b'\n', 0]), "CRLF");
    let inf = Inf::from_bytes(&bytes);
    let names: Vec<&str> = inf.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["Unicode", "System Access", "Event Audit", "Privilege Rights", "Registry Values", "Group Membership", "Version"]);

    assert_eq!(inf.get("Unicode", "Unicode").unwrap().text(), "yes");
    assert_eq!(inf.get("Version", "signature").unwrap().text(), "$CHICAGO$");
    assert_eq!(inf.get("Version", "Revision").unwrap().number(), Some(1));

    let sa = inf.section("System Access").unwrap();
    let n = |k: &str| sa.get(k).and_then(|l| l.number());
    assert_eq!(n("MinimumPasswordLength"), Some(14));
    assert_eq!(n("LockoutBadCount"), Some(3));
    assert_eq!((n("MaximumPasswordAge"), n("MinimumPasswordAge"), n("PasswordHistorySize")), (Some(60), Some(1), Some(24)));
    assert_eq!((n("PasswordComplexity"), n("ResetLockoutCount"), n("LockoutDuration")), (Some(1), Some(15), Some(15)));
    assert_eq!(sa.get("NewAdministratorName").unwrap().text(), "LocalAdmin");
    assert_eq!(sa.settings().count(), 10);

    // What Restricted Groups (a later task) reads: keys and raw lines are kept.
    let gm = inf.section("Group Membership").unwrap();
    assert_eq!(gm.lines.len(), 2);
    assert!(gm.get("*S-1-5-32-544__Memberof").unwrap().fields().is_empty());
    let members = gm.get("*s-1-5-32-544__members").unwrap();
    assert_eq!(members.fields(), ["*S-1-5-21-2715873290-3398765432-1234567890-1104", "jdoe"]);
    assert_eq!(members.raw, "*S-1-5-32-544__Members = *S-1-5-21-2715873290-3398765432-1234567890-1104,jdoe");

    let pr = inf.get("Privilege Rights", "SeInteractiveLogonRight").unwrap();
    assert_eq!(pr.fields().len(), 2);
    let rv = inf.get("Registry Values", r"MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash").unwrap();
    assert_eq!(rv.fields(), ["4", "1"]);
    assert_eq!(inf.get("Event Audit", "AuditLogonEvents").unwrap().number(), Some(3));
}

#[test]
fn a_gpo_with_precedence_overrides_the_fixture_per_setting() {
    let base = Inf::from_bytes(&fixture("GptTmpl.inf"));
    let ou = Inf::parse("[System Access]\r\nLockoutBadCount = 5\r\n[Group Membership]\r\n*S-1-5-32-544__Members = asmith\r\n");
    let docs = vec![("Default Domain Policy".to_string(), base), ("Linux Servers".to_string(), ou)];
    let sa = merge(&docs, "System Access");
    assert_eq!(sa.len(), 10);
    let get = |k: &str| sa.iter().find(|m| m.line.key_is(k)).map(|m| (m.source.as_str(), m.line.number()));
    assert_eq!(get("LockoutBadCount"), Some(("Linux Servers", Some(5))));
    assert_eq!(get("MinimumPasswordLength"), Some(("Default Domain Policy", Some(14))));
    let gm = merge(&docs, "Group Membership");
    let members = gm.iter().find(|m| m.line.key_is("*S-1-5-32-544__Members")).unwrap();
    assert_eq!((members.source.as_str(), members.line.fields()), ("Linux Servers", vec!["asmith".to_string()]));
}

/// `fixtures/inf/GptTmpl-restricted-groups.inf`: Restricted Groups as GPMC saves them,
/// both lines for every group (the one not set is empty), SIDs with `*`, names, and
/// spaces after the commas.
#[test]
fn restricted_groups_fixture_keeps_both_forms() {
    let bytes = fixture("GptTmpl-restricted-groups.inf");
    assert_eq!(&bytes[..4], &[0xFF, 0xFE, b'[', 0], "UTF-16LE with a byte order mark");
    assert!(bytes.windows(4).any(|w| w == [b'\r', 0, b'\n', 0]), "CRLF");
    let inf = Inf::from_bytes(&bytes);
    let gm = inf.section("Group Membership").unwrap();
    let keys: Vec<&str> = gm.settings().map(|l| l.key.as_deref().unwrap()).collect();
    assert_eq!(
        keys,
        [
            "*S-1-5-32-544__Memberof",
            "*S-1-5-32-544__Members",
            "*S-1-5-32-545__Memberof",
            "*S-1-5-32-545__Members",
            "*S-1-5-21-2715873290-3398765432-1234567890-1110__Memberof",
            "*S-1-5-21-2715873290-3398765432-1234567890-1110__Members",
            "devs__Memberof",
            "devs__Members",
        ]
    );
    assert_eq!(gm.get("*S-1-5-32-544__Members").unwrap().fields(), ["*S-1-5-21-2715873290-3398765432-1234567890-1104", "CORP\\jdoe", "admin"]);
    assert!(gm.get("*S-1-5-32-545__Members").unwrap().fields().is_empty(), "an empty list");
    assert_eq!(gm.get("*S-1-5-21-2715873290-3398765432-1234567890-1110__Memberof").unwrap().fields(), ["*S-1-5-32-544"]);
    assert_eq!(gm.get("DEVS__MEMBERS").unwrap().fields(), ["CORP\\asmith", "*S-1-5-21-2715873290-3398765432-1234567890-1107"]);
}
