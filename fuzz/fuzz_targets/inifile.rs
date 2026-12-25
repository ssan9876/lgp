//! gpt.ini and scripts.ini from SYSVOL: decoding, parsing and the scripts
//! list must not panic, nor take time that grows with the square of the list.
#![no_main]

use lgp_core::inifile::{self, Ini};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ini = Ini::from_bytes(data);
    for section in ["Startup", "Shutdown", "Logon", "Logoff"] {
        let _ = inifile::scripts_in(&ini, section);
    }
    // A list as long as a two-byte input says: a file that spells one out is
    // longer than the inputs libFuzzer makes (#89).
    if let &[a, b] = data {
        let n = usize::from(u16::from_le_bytes([a, b]));
        let text: String = (0..n).map(|i| format!("{i}CmdLine={i}.sh\n")).collect();
        assert_eq!(inifile::scripts_in(&Ini::parse(&format!("[Logon]\n{text}")), "Logon").len(), n);
    }
    let _ = (ini.get("General", "Version"), ini.get("General", "displayName"));
});
