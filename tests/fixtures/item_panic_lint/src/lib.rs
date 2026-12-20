//! ```bless
//! case item_panic_lint
//!
//! case item_panic_lint_select_file
//! args -e file
//! ```
#![allow(dead_code)]

fn panic_source() {
    panic!("source");
}

#[deny(sniff_test::panic)]
fn denied() {
    panic_source();
}

#[warn(sniff_test::panic)]
fn warned() {
    panic_source();
}

#[allow(sniff_test::panic)]
fn allowed() {
    panic_source();
}

#[deny(sniff_test::panic)]
fn justified() {
    // PANIC: This path is intentionally handled here.
    panic!("handled");
}

/// # Panics
///
/// This function intentionally propagates its panic contract.
#[deny(sniff_test::panic)]
fn documented() {
    panic!("documented");
}

struct Holder;

impl Holder {
    #[deny(sniff_test::panic)]
    fn method(&self) {
        panic_source();
    }
}

#[deny(sniff_test::safety)]
fn unsafe_unhandled(ptr: *const u8) -> u8 {
    unsafe { *ptr }
}

#[deny(sniff_test::safety)]
fn unsafe_justified(ptr: *const u8) -> u8 {
    // SAFETY: the caller guarantees that ptr points to a valid byte.
    unsafe { *ptr }
}

#[deny(sniff_test::allocation)]
fn allocation_unhandled() -> Box<u32> {
    Box::new(7)
}

#[deny(sniff_test::allocation)]
fn allocation_justified() -> Box<u32> {
    // ALLOCATION: this function intentionally allocates one box.
    Box::new(8)
}

#[deny(sniff_test::file)]
fn file_unhandled(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::write(path, b"data")
}

#[deny(sniff_test::file)]
fn file_justified(path: &std::path::Path) -> std::io::Result<()> {
    // FILE: this function intentionally writes the supplied path.
    std::fs::write(path, b"data")
}
