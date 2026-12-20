// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

pub fn selected_panic(flag: bool) {
    assert!(flag, "selected panic");
}

pub fn adjacent_panic(flag: bool) {
    assert!(flag, "adjacent panic");
}

#[warn(sniff_test::panic)]
pub fn caller(flag: bool) {
    selected_panic(flag);
    adjacent_panic(flag);
    source_contract_dependency::dependency_panic(flag);
    source_contract_dependency_v2::dependency_panic(flag);
}

pub mod trait_api;
