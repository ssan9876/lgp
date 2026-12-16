//! Registry.pol from SYSVOL: parse must not panic, and what it accepts must
//! survive a write and a second parse unchanged.
#![no_main]

use lgp_core::regpol::{self, RegValue};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(entries) = regpol::parse(data) else { return };
    for e in &entries {
        let v = e.value();
        let _ = (v.as_u32(), v.as_string(), v.as_lines(), v.display());
        // Decoding is canonical: encoding a decoded value and decoding it again gives the same value.
        let (ty, bytes) = v.encode();
        assert_eq!(RegValue::decode(ty, &bytes), v);
    }
    let again = regpol::parse(&regpol::write(&entries)).expect("a written Registry.pol parses");
    assert_eq!(again, entries);
});
