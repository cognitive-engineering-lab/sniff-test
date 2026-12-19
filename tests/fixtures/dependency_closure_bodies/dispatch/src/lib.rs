struct Quiet;
struct Panicking;

impl dependency_closure_dep::Action for Quiet {
    fn run(&self) {}
}

impl dependency_closure_dep::Action for Panicking {
    fn run(&self) {
        panic!("concrete closure dispatch");
    }
}

#[deny(sniff_test::panic)]
pub fn quiet_dispatch() {
    dependency_closure_dep::dispatch(Quiet)();
}

#[deny(sniff_test::panic)]
pub fn panicking_dispatch() {
    dependency_closure_dep::dispatch(Panicking)();
}
