//! Group Policy Preferences XML from SYSVOL: decoding and parsing must not panic.
#![no_main]

use lgp_core::gpp;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(file) = gpp::parse(data) else { return };
    for item in &file.items {
        let _ = (item.prop("action"), item.prop_bool("disabled"), item.action.name());
        for f in &item.filters {
            let _ = f.attr("name");
        }
    }
});
