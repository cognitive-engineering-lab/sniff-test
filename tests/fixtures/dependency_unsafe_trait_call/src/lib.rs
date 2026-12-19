use dependency_unsafe_trait_call_dep::Action;

struct Local;

impl Action for Local {
    unsafe fn apply() {}
}

#[deny(sniff_test::safety)]
pub fn justified_caller() {
    dependency_unsafe_trait_call_dep::invoke::<Local>();
}

#[deny(sniff_test::safety)]
pub fn unjustified_caller() {
    dependency_unsafe_trait_call_dep::invoke_unjustified::<Local>();
}

#[deny(sniff_test::safety)]
pub fn ambiguous_dependency_contract() {
    dependency_unsafe_trait_call_dep::ambiguous_obligation();
}
