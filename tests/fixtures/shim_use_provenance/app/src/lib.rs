pub fn application_use() {
    let callback: fn() = shim_use_vendor::callback;
    shim_use_vendor::invoke(callback);
}

pub fn vendor_use() {
    shim_use_vendor::internal_use();
}
