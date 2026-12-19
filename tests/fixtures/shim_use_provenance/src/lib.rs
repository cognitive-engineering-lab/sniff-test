#[warn(sniff_test::panic, sniff_test::safety)]
pub fn application_use() {
    let callback: fn() = shim_use_vendor::callback;
    shim_use_vendor::invoke(callback);
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn vendor_use() {
    shim_use_vendor::internal_use();
}
