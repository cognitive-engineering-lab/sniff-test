#[warn(sniff_test::panic)]
pub fn justified() -> Option<u8> {
    dependency_closure_dep::justified(Some(1))
}

struct Quiet;

impl dependency_closure_dep::Action for Quiet {
    fn run(&self) {}
}

#[warn(sniff_test::panic)]
pub fn quiet_dispatch() {
    dependency_closure_dep::dispatch(Quiet)();
}

#[warn(sniff_test::safety)]
pub fn inherited_safety(value: &u8) -> u8 {
    dependency_closure_dep::nested_read(value)
}

#[warn(sniff_test::panic)]
pub fn unused_closure(value: Option<u8>) {
    let _closure = dependency_closure_dep::make_consumer(value);
}
