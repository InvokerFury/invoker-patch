//! Coverage-guided search over the readers of `invoker-hostile-input`.
//! `INVOKER_FUZZ_TARGET` names the reader, see `docs/security/testing.md`.
#![no_main]

use std::sync::LazyLock;

use invoker_hostile_input::{TARGETS, Target};
use libfuzzer_sys::fuzz_target;

static TARGET: LazyLock<&Target> = LazyLock::new(|| {
    let name = std::env::var("INVOKER_FUZZ_TARGET").unwrap_or_default();
    TARGETS.iter().find(|t| t.name == name).unwrap_or_else(|| {
        let names: Vec<_> = TARGETS.iter().map(|t| t.name).collect();
        panic!("set INVOKER_FUZZ_TARGET to one of {names:?}")
    })
});

fuzz_target!(|data: &[u8]| {
    (TARGET.run)(data);
});
