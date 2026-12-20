// Both FnOnce bodies capture generic state and need defining-artifact facts.
pub fn nested<T>(value: Option<T>) -> Option<T> {
    let outer = move || {
        let inner = move || {
            assert!(value.is_some(), "nested dependency closure");
            value
        };
        inner()
    };
    outer()
}
