//! Deliberately omit `analysis.effect-doc-matching` to exercise its permissive
//! `any-justification` default.
//! ```bless
//! ```

#[warn(sniff_test::safety)]
pub fn named_safety_contract_accepts_one_line() {
    // SAFETY: the caller established the contract.
    unsafe {
        named_safety_contract();
    }
}

#[warn(sniff_test::safety)]
pub fn unnamed_safety_contract_accepts_one_line() {
    // SAFETY: the caller established the contract.
    unsafe {
        unnamed_safety_contract();
    }
}

#[warn(sniff_test::panic)]
pub fn named_panic_contract_accepts_one_line() {
    // PANIC: the caller established the contract.
    named_panic_contract();
}

#[warn(sniff_test::panic)]
pub fn unnamed_panic_contract_accepts_one_line() {
    // PANIC: the caller established the contract.
    unnamed_panic_contract();
}

/// # Safety
///
/// - allocation: the caller must own the allocation.
///   - initialized: every byte must be initialized.
///   - aligned: the allocation must have the required alignment.
/// - lifetime: the allocation must remain live for the call.
unsafe fn named_safety_contract() {}

/// # Safety
///
/// - The caller must own the allocation.
///   - Every byte must be initialized.
///   - The allocation must have the required alignment.
/// - The allocation must remain live for the call.
unsafe fn unnamed_safety_contract() {}

/// # Panics
///
/// 1. nonzero: the divisor must not be zero.
///    1. bounded: the input must be within the supported range.
///    2. audited: the call path must have been audited.
/// 2. stable: the backing state must not change during the call.
fn named_panic_contract() {}

/// # Panics
///
/// 1. The divisor must not be zero.
///    1. The input must be within the supported range.
///    2. The call path must have been audited.
/// 2. The backing state must not change during the call.
fn unnamed_panic_contract() {}

#[warn(sniff_test::safety)]
pub fn std_lib_with_sub_obligations() {
    let v = [1, 2, 3];
    // SAFETY: ptr and len are valid for the lifetime of v.
    let _ = unsafe {
        std::slice::from_raw_parts(v.as_ptr(), v.len())
    };
} 
