pub trait Action {
    fn run(&self);
}

// Generic source facts must not replace the concrete consumer's trait target.
pub fn dispatch<T: Action>(value: T) -> impl Fn() {
    move || value.run()
}
