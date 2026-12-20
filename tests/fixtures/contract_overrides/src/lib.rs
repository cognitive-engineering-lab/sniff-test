use std::ptr::NonNull;

pub fn panic_contract(flag: bool) {
    assert!(flag, "flag must be true");
}

#[warn(sniff_test::panic)]
pub fn panic_override_missing_marker(flag: bool) {
    panic_contract(flag);
}

pub unsafe fn synthetic_read(ptr: *const u8) -> u8 {
    // SAFETY:
    // - valid_ptr: delegated to the caller.
    // - initialized: delegated to the caller.
    unsafe { *ptr }
}

#[warn(sniff_test::safety)]
pub fn safety_override_missing_requirement() -> u8 {
    let byte = 7;
    let ptr = NonNull::from(&byte);

    // SAFETY:
    // - valid_ptr: NonNull was created from a live reference.
    unsafe { synthetic_read(ptr.as_ptr()) }
}

/// # Panics
///
/// - original: `flag` must be true.
///
/// # Safety
///
/// - original: `ptr` must be valid for reads.
pub unsafe fn replaced_contract(flag: bool, ptr: *const u8) -> u8 {
    assert!(flag, "flag must be true");
    // SAFETY: delegated to the caller.
    unsafe { *ptr }
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn replaced_contract_caller(flag: bool) -> u8 {
    let byte = 7;
    // SAFETY: original: the pointer comes from a live reference.
    unsafe { replaced_contract(flag, &byte) }
}

/// # Panics
///
/// - original: `flag` must be true.
///
/// # Safety
///
/// - original: `ptr` must be valid for reads.
pub unsafe fn erased_contract(flag: bool, ptr: *const u8) -> u8 {
    assert!(flag, "flag must be true");
    // SAFETY: delegated to the caller.
    unsafe { *ptr }
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn erased_contract_caller(flag: bool) -> u8 {
    let byte = 7;
    // SAFETY: original: the pointer comes from a live reference.
    unsafe { erased_contract(flag, &byte) }
}
