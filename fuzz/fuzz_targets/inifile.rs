//! gpt.ini and scripts.ini from SYSVOL: decoding, parsing and the scripts
//! list must not panic.
#![no_main]

use lgp_core::inifile::{self, Ini};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ini = Ini::from_bytes(data);
    for section in ["Startup", "Shutdown", "Logon", "Logoff"] {
        let _ = inifile::scripts_in(&ini, section);
    }
    let _ = (ini.get("General", "Version"), ini.get("General", "displayName"));
});
