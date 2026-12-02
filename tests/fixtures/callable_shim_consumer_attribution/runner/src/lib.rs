#[inline(never)]
pub fn run<F: Fn()>(callback: F) {
    callback();
}

#[inline(never)]
pub fn run_own_callback() {
    run(shim_attribution_callback::work);
}
