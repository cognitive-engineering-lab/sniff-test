/// # Safety
///
/// This fixture operation has no preconditions.
unsafe fn perform() {}

macro_rules! perform_once {
    () => {{
        // SAFETY: `perform` has no preconditions in this fixture.
        unsafe { perform() }
    }};
}

#[deny(sniff_test::safety)]
pub fn marked_expansions_are_justified() {
    perform_once!();
    perform_once!();
}

#[deny(sniff_test::safety)]
pub fn direct_call_requires_justification() {
    unsafe { perform() }
}
