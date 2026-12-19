pub trait Operation {
    fn execute(&self);
}

#[warn(sniff_test::panic)]
pub fn caller<T: Operation>(value: &T) {
    value.execute();
}
