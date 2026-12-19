#[warn(sniff_test::panic, sniff_test::safety)]
pub fn dependency_effects_through_a_are_trusted() {
    trusted_a::dependency_effect();
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn a_callback_through_b_is_trusted() {
    trusted_a::own_callback();
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn safety_through_a_is_trusted() {
    trusted_a::safety_effect();
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn implicit_std_dependencies_through_a_are_trusted() {
    trusted_a::std_dependency_effect();
}
