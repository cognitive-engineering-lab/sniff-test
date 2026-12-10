//! ```bless
//! case signed_division_allow
//! args --manifest signed-division-allow.toml -e panic
//!
//! case signed_division_deny
//! args --manifest signed-division-deny.toml -e panic
//!
//! case signed_division_warn
//! args -e panic
//! ```

pub fn quotient(x: i32, y: i32) -> i32 {
    x / y
}

fn forward(n: Option<usize>, f: impl FnOnce(usize) -> Vec<u8>) {
    let _ = n.map(f);
}

pub fn suppliers(n: Option<usize>) {
    // PANIC: The supplied length is bounded by the caller.
    let _ = n.map(Vec::<u8>::with_capacity);
    forward(n, Vec::with_capacity);
}

fn check(x: bool) {
    assert!(x);
}

pub fn repeated(x: bool) {
    check(x);
    check(x);
}

pub trait Work {
    fn run(&self);
}

fn dispatch(x: &dyn Work) {
    x.run();
}

pub fn repeated_dispatch(x: &dyn Work) {
    dispatch(x);
    dispatch(x);
}
