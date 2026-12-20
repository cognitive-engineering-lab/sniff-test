/// # Panics
/// Panics when the flag is true.
pub fn documented(flag: bool) {
    assert!(!flag);
}

fn invoke(callback: Box<dyn Fn(bool)>) {
    callback(true);
}

pub fn forward<F: Fn(bool) + 'static>(callback: F) {
    invoke(Box::new(callback));
}

pub fn select() {
    forward(documented);
}
