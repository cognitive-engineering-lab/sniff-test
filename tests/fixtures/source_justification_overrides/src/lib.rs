//! ```bless
//! case source_justification_overrides_ignore_disabled_effects
//! args --effect safety
//!
//! case source_justification_overrides_match_only_selected_sites
//!
//! case source_justification_overrides_use_source_callsite_probing
//! args --manifest source-callsite.toml
//! ```

// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

#[deny(sniff_test::panic)]
pub fn local_selected(denominator: usize) -> usize {
    12 / denominator
}

#[deny(sniff_test::panic)]
pub fn local_control(denominator: usize) -> usize {
    12 / denominator
}

#[deny(sniff_test::panic)]
pub fn named_selected() {
    justification_dependency::contract();
}

#[deny(sniff_test::panic)]
pub fn named_control() {
    justification_dependency::contract();
}

#[deny(sniff_test::panic)]
pub fn dependency_selected() {
    justification_dependency::selected();
}

#[deny(sniff_test::panic)]
pub fn dependency_control() {
    justification_dependency::control();
}
