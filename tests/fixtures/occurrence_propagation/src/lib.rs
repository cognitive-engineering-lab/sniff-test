/// # Panics
/// - nonzero: the argument must be nonzero.
/// - positive: the argument must be positive.
fn inner(x: i32) {
    assert!(x > 0);
}

fn a(x: i32) {
    inner(x);
}

/// # Panics
/// - positive: the argument must be positive.
pub fn outer(x: i32) {
    if x < 0 {
        panic!("negative");
    }
    a(x);
}

pub fn calls_outer(x: i32) {
    // PANIC:
    // - positive: one is positive.
    outer(1);
    outer(x);
}

fn diamond(x: i32) {
    // PANIC:
    // - nonzero: accepted on this path.
    a(x);
    // PANIC:
    // - positive: accepted on this path.
    a(x);
}

pub fn calls_diamond(x: i32) {
    diamond(x);
}

fn repeated(x: i32) {
    a(x);
    a(x);
}

pub fn calls_repeated(x: i32) {
    repeated(x);
}
