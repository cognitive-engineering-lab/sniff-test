// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

pub fn selected_panic(flag: bool) {
    assert!(flag, "selected panic");
}

pub mod trait_api;

#[warn(sniff_test::panic)]
pub fn justified(flag: bool) {
    // PANIC:
    // - selected: this caller has checked the flag.
    selected_panic(flag);
    // PANIC:
    // - dependency: this caller has checked the flag.
    source_contract_dependency::dependency_panic(flag);
}
