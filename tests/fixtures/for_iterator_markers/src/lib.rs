//! ```bless
//! args -e panic
//! ```

pub fn unmarked(values: &[usize]) {
    for pair in values.iter().enumerate() {
        std::hint::black_box(pair);
    }
}

pub fn marked(values: &[usize]) {
    // PANIC: The indices produced by enumerate fit in usize.
    // PANIC: Each successful next consumes one element of the finite slice.
    for pair in values.iter().enumerate() {
        std::hint::black_box(pair);
    }
}
