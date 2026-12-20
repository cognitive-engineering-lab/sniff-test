/// # Safety
///
/// The caller must uphold this fixture's synthetic safety invariant.
unsafe fn perform() {}

macro_rules! perform_twice_without_marker {
    () => {{
        unsafe { perform() };
        unsafe { perform() };
    }};
}

macro_rules! call_perform_twice_with_one_marker {
    () => {{
        // SAFETY: this fixture's operations have no additional requirements.
        perform_twice_without_marker!()
    }};
}

#[deny(sniff_test::safety)]
pub fn reused_marker_within_one_macro_expansion() {
    call_perform_twice_with_one_marker!();
}

/// # Safety
///
/// Requirements:
///
/// - initialized: shared state must be initialized.
/// - exclusive: no concurrent access is allowed.
pub fn safe_obligation() {}

macro_rules! call_safe_obligation_twice {
    () => {{
        safe_obligation();
        safe_obligation();
    }};
}

macro_rules! call_safe_obligation_twice_with_partial_marker {
    () => {{
        // SAFETY:
        // - initialized: this fixture initializes the shared state.
        call_safe_obligation_twice!()
    }};
}

#[deny(sniff_test::safety)]
pub fn reused_partial_marker_for_safe_obligations() {
    call_safe_obligation_twice_with_partial_marker!();
}

#[allow(unused_unsafe)]
#[deny(sniff_test::safety)]
pub fn reused_partial_marker_for_safe_obligations_inside_unsafe_block() {
    // SAFETY:
    // - initialized: this fixture initializes the shared state.
    unsafe {
        safe_obligation();
        safe_obligation();
    }
}
