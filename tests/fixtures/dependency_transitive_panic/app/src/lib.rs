//! ```bless
//! case dependency_panic_diagnostics
//!
//! case dependency_transitive_panic
//!
//! case source_crates_local_only
//! args --manifest source-crates-local-only.toml -e panic
//!
//! case source_crates_selected_dependency
//! args --manifest source-crates-selected-dependency.toml -e panic
//! ```

pub fn app(flag: bool) {
    dependency_transitive_panic_middle::middle(flag);
}

// pub fn app_again(flag: bool) {
//     dependency_transitive_panic_middle::middle(flag);
// }
