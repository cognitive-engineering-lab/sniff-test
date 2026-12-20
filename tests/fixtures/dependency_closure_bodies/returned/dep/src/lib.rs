// The closure escapes the dependency and is called as FnMut by the consumer.
pub fn make_consumer<T>(mut value: Option<T>) -> impl FnMut() -> Option<T> {
    move || {
        assert!(value.is_some(), "returned dependency closure");
        value.take()
    }
}
