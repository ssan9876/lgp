//! GptTmpl.inf from SYSVOL: parsing, the line accessors and merge must not
//! panic, and the sections written back as text must parse to the same template.
#![no_main]

use lgp_core::inf::{self, Inf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let inf = Inf::from_bytes(data);
    for s in &inf.sections {
        for l in &s.lines {
            let _ = (l.fields(), l.text(), l.number());
        }
        let _ = s.settings().count();
    }
    let docs = [("first", inf.clone()), ("second", inf.clone())];
    for s in &inf.sections {
        let _ = inf::merge(&docs, &s.name);
    }

    let mut text = String::new();
    for s in &inf.sections {
        text.push('[');
        text.push_str(&s.name);
        text.push_str("]\n");
        for l in &s.lines {
            text.push_str(&l.raw);
            text.push('\n');
        }
    }
    assert_eq!(Inf::parse(&text), inf);
});
