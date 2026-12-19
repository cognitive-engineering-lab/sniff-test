#[deny(sniff_test::panic)]
pub fn root(value: Option<u8>) -> Option<u8> {
    dependency_closure_dep::check_value(value)
}

#[deny(sniff_test::panic)]
pub fn justified() -> Option<u8> {
    dependency_closure_dep::justified(Some(1))
}

#[warn(sniff_test::safety)]
pub fn unsafe_body(pointer: *const u8) -> u8 {
    dependency_closure_dep::read_pointer(pointer)
}
