//! ```bless
//! case source_aggregation_emits_one_diagnostic_per_root
//!
//! case source_aggregation_emits_one_warning_per_root
//! args --manifest source-aggregation-emits-one-warning-per-root.toml
//!
//! case source_aggregation_json_retains_each_report_root
//! ```

fn shared_panic_source() {
    panic!("shared source");
}

pub fn first_api() {
    shared_panic_source();
}

pub fn second_api() {
    shared_panic_source();
}
