//! ```bless
//! case only_panic_tag
//!
//! case explicit_file_without_tags
//! args -e file
//!
//! case safety_fallback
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

#[allow(sniff_test::panic)]
pub fn suppressed(ptr: *const u8) {
    let _ = unsafe { *ptr };
    panic!("suppressed");
}

pub fn other() {
    panic!("visible only with default panic roots");
}
