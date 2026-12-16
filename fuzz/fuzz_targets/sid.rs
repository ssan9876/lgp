//! SIDs from LDAP (binary) and from GPOs (`S-1-...` text): parsing must not
//! panic, and a parsed SID must survive both forms unchanged.
#![no_main]

use lgp_core::sid::Sid;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((sid, n)) = Sid::from_bytes(data) {
        assert!(n <= data.len());
        assert_eq!(sid.to_bytes(), &data[..n]);
        assert_eq!(sid.to_string().parse::<Sid>().as_ref(), Ok(&sid));
    }
    if let Ok(sid) = String::from_utf8_lossy(data).parse::<Sid>() {
        assert_eq!(sid.to_string().parse::<Sid>().as_ref(), Ok(&sid));
        let _ = sid.with_rid(500);
    }
});
