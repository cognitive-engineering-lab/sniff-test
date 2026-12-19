#[allow(sniff_test::panic)]
pub fn suppressed(ptr: *const u8) {
    let _ = unsafe { *ptr };
    panic!("suppressed");
}

pub fn other() {
    panic!("visible only with default panic roots");
}
