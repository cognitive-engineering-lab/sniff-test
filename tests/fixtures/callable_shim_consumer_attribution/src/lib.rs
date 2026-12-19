//! ```bless
//! args -e panic
//! ```

#[warn(sniff_test::panic)]
pub fn application_supplies_callback() {
    shim_attribution_runner::run(shim_attribution_callback::work);
}

#[warn(sniff_test::panic)]
pub fn runner_supplies_callback() {
    shim_attribution_runner::run_own_callback();
}

#[warn(sniff_test::panic)]
pub fn trusted_callback_has_no_contract() {
    shim_attribution_runner::run(shim_attribution_callback::undocumented_work);
}

#[warn(sniff_test::panic)]
pub fn outer_trust_covers_callback_obligation() {
    shim_attribution_runner::invoke_through_dependency();
}
