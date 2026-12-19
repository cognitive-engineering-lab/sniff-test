pub trait Runner {
    fn run(&self);
    fn unused(&self) { panic!("unused vtable method"); }
}

pub fn drive(value: &dyn Runner) {
    dispatch(value);
}

fn dispatch(value: &dyn Runner) {
    value.run();
}
