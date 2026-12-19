fn read_copy<T: Copy>(value: &T) -> T {
    // SAFETY: `value` is a valid, initialized `T`.
    unsafe { std::ptr::read(value) }
}

#[deny(sniff_test::safety)]
pub fn reused_marker_across_generic_instances() {
    let byte = 7_u8;
    let word = 11_u16;
    let _ = read_copy(&byte);
    let _ = read_copy(&word);
}
