//! ```bless
//! case both_tagged
//!
//! case attribute_roots_panic_safety
//! args -e safety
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

#[deny(sniff_test::safety)]
fn tagged_safety(ptr: *const u8) -> u8 {
    unsafe { *ptr }
}

#[allow(sniff_test::panic)]
pub fn suppressed(ptr: *const u8) {
    let _ = unsafe { *ptr };
    panic!("suppressed");
}

pub fn other() {
    panic!("visible only with default panic roots");
}
