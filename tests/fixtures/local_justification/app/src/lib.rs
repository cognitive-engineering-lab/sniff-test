//! ```bless
//! case auditable_dependency_source_folds_local_justification_paths
//! args -e panic
//! ```

#[inline(never)]
fn left(value: usize) {
    helper::wrapper(value);
}

#[inline(never)]
fn right(value: usize) {
    helper::invoke!(value);
}

#[inline(never)]
fn dispatch(value: usize) {
    left(value);
    right(value);
}

pub fn run(value: usize) {
    dispatch(value);
}

pub fn marked_macro() {
    // PANIC: The literal is nonzero.
    helper::invoke!(1);
}

pub fn marked_call() {
    // PANIC: The literal is nonzero.
    helper::wrapper(1);
}

pub fn direct_macro(value: usize) {
    helper::invoke!(value);
}
