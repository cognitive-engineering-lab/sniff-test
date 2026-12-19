//! ```bless
//! case all_tagged_effects
//!
//! case independent_effect_fallback
//! args -e panic -e safety
//! ```

#![allow(dead_code)]

#[warn(sniff_test::panic)]
fn tagged_panic(ptr: *const u8) {
    let _ = unsafe { *ptr };
    helper();
}

fn helper() {
    panic!("reachable through tagged_panic");
}

#[warn(sniff_test::allocation)]
pub fn allocate() -> Box<u8> {
    Box::new(42)
}

#[allow(sniff_test::panic)]
pub fn suppressed(ptr: *const u8) {
    let _ = unsafe { *ptr };
    panic!("suppressed");
}

pub fn other() {
    panic!("visible only with default panic roots");
}
