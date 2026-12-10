//! ```bless
//! case source_justification_overrides_ignore_disabled_effects
//! args --effect safety
//!
//! case source_justification_overrides_match_only_selected_sites
//!
//! case source_justification_overrides_preserve_marker_ambiguity
//! args --manifest ambiguous.toml
//!
//! case source_justification_overrides_preserve_missing_requirements
//! args --manifest partial.toml
//!
//! case source_justification_overrides_use_source_callsite_probing
//! args --manifest source-callsite.toml
//! ```

pub fn local_selected(denominator: usize) -> usize {
    12 / denominator
}

pub fn local_control(denominator: usize) -> usize {
    12 / denominator
}

pub fn named_selected() {
    justification_dependency::contract();
}

pub fn named_control() {
    justification_dependency::contract();
}

pub fn dependency_selected() {
    justification_dependency::selected();
}

pub fn dependency_control() {
    justification_dependency::control();
}

#[allow(dead_code)]
fn ambiguous(first: usize, second: usize) {
    let _ = 12 / first;
    let _ = 24 / second;
}
