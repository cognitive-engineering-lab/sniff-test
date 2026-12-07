/// # Panics
/// Panics when the value is zero.
#[inline(never)]
pub fn checked(value: usize) {
    assert!(value != 0);
}

#[inline(never)]
pub fn wrapper(value: usize) {
    checked(value);
}

#[macro_export]
macro_rules! invoke {
    ($value:expr) => {
        $crate::wrapper($value)
    };
}
