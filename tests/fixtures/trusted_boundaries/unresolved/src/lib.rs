#[warn(sniff_test::panic, sniff_test::safety)]
pub fn trusted_unresolved_wrapper(callback: fn()) {
    callback();
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn untrusted_unresolved_wrapper(callback: fn()) {
    callback();
}
