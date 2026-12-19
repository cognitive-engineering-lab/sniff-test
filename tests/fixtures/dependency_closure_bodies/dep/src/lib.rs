// Cross-crate instantiations must retain the defining closure's source facts,
// even when the generic parent's call cannot resolve in the dependency.
pub fn check_value<T>(value: Option<T>) -> Option<T> {
    let closure = || {
        assert!(value.is_some(), "dependency closure");
        value
    };
    closure()
}

pub fn justified<T>(value: Option<T>) -> Option<T> {
    let closure = || {
        // PANIC: The caller supplies a present value.
        assert!(value.is_some(), "justified dependency closure");
        value
    };
    closure()
}

pub fn read_pointer<T: Copy>(pointer: *const T) -> T {
    let closure = || {
        unsafe { *pointer }
    };
    closure()
}
