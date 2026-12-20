pub trait Operation {
    fn execute(&self);
}

#[warn(sniff_test::panic)]
pub fn justified<T: Operation>(value: &T) {
    // PANIC:
    // - implemented: this caller accepts the implementation's contract.
    value.execute();
}
