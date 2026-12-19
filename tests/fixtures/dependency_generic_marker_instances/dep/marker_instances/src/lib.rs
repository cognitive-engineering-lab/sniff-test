/// # Panics
pub fn checked() {}

pub fn generic<T>() {
    checked();
}

pub fn check_size<T>() {
    assert!(std::mem::size_of::<T>() < usize::MAX);
    for _ in [1, 2].iter().enumerate() {}
}
