#[deny(sniff_test::panic)]
pub fn returned(value: Option<u8>) -> Option<u8> {
    let mut closure = dependency_closure_dep::make_consumer(value);
    closure()
}
