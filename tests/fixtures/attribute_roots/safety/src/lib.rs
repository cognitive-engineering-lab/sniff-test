#![allow(dead_code)]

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
