//! Propagation should reach the panic at the end of the call chain.
//! Each call below contributes to that result.

fn step_one(flag: bool) {
    step_two(flag);
}

fn step_two(flag: bool) {
    assert!(flag, "flag must be set");
}

pub fn deep_chain(flag: bool) {
    step_one(flag);
}
