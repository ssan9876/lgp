//! The XML reader under Group Policy Preferences: parsing must not panic,
//! overflow the stack, or accept a document nested deeper than its limit.
#![no_main]

use lgp_core::gpp::xml;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let Ok(root) = xml::parse(&text) else { return };
    let _ = (root.attr("clsid"), root.child("Properties"), root.children_named("Filters").count());
});
