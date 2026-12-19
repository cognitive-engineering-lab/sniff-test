// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

#[deny(sniff_test::panic)]
pub fn named_selected() {
    justification_dependency::contract();
}
