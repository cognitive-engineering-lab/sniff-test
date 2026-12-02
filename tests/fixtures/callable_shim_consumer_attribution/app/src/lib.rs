pub fn application_supplies_callback() {
    shim_attribution_runner::run(shim_attribution_callback::work);
}

pub fn runner_supplies_callback() {
    shim_attribution_runner::run_own_callback();
}
