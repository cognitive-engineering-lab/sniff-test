pub fn invoke(callback: impl Fn()) {
    callback();
}

/// # Panics
/// Always panics.
pub fn panic_transform() {
    panic!("trusted callback selected by an untrusted consumer");
}

pub fn invoke_boxed<F: Fn()>(callback: F) {
    let erased = Box::new(callback) as Box<dyn Fn()>;
    erased();
}

pub fn invoke_borrowed<F: Fn()>(callback: F) {
    let erased = &callback as &dyn Fn();
    erased();
}

pub fn forward_boxed<F: Fn()>(callback: F) {
    invoke_boxed(callback);
}

pub fn select_in_dependency() {
    invoke(panic_transform);
    invoke_boxed(panic_transform);
    invoke_borrowed(panic_transform);
}
