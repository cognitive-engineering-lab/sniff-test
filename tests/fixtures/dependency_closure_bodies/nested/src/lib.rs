#[deny(sniff_test::panic)]
pub fn nested(value: Option<u8>) -> Option<u8> {
    dependency_closure_dep::nested(value)
}
