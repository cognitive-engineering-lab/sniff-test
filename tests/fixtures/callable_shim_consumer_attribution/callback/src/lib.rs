/// # Panics
///
/// The callback always panics.
#[inline(never)]
pub fn work() {
    panic!("callback panic");
}

#[inline(never)]
pub fn undocumented_work() {
    panic!("undocumented implementation panic");
}

#[inline(never)]
pub fn invoke<F: Fn()>(callback: F) {
    callback();
}
