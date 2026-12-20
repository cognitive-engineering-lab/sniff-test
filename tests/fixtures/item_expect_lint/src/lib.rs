//! ```bless
//! case item_expect_lint
//!
//! case item_expect_lint_select_file
//! args -e file
//! ```

#![allow(dead_code)]

#[expect(sniff_test::panic)]
pub fn div(left: u64, right: u64) -> u64 {
    left / right
}

#[expect(sniff_test::safety)]
pub fn read(ptr: *const u8) -> u8 {
    unsafe { *ptr }
}

#[expect(sniff_test::panic)]
pub fn no_panic() -> u64 {
    1
}

#[expect(sniff_test::panic)]
pub fn justified_div(left: u64, right: u64) -> u64 {
    // PANIC: the caller guarantees a nonzero divisor.
    left / right
}

/// # Panics
///
/// Panics if `right` is zero.
#[expect(sniff_test::panic)]
pub fn documented_div(left: u64, right: u64) -> u64 {
    left / right
}

#[expect(unused_variables)]
pub fn rustc_expected(unused: u64) {}
