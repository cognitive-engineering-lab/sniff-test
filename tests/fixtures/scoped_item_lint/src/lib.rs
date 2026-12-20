#![allow(dead_code)]
#![warn(sniff_test::panic)]

fn crate_warned() {
    panic!("crate");
}

#[allow(sniff_test::panic)]
fn function_allowed() {
    panic!("allowed");
}

#[deny(sniff_test::panic)]
mod denied {
    fn private_function() {
        panic!("module");
    }

    pub struct Holder;

    impl Holder {
        fn method(&self) {
            panic!("impl method");
        }
    }

    pub trait Trait {
        fn default_method(&self) {
            panic!("trait method");
        }
    }

    #[allow(sniff_test::panic)]
    fn locally_allowed() {
        panic!("local override");
    }

    #[warn(sniff_test::panic)]
    mod warned {
        fn nested_function() {
            panic!("nested override");
        }
    }
}

struct Outside;

#[deny(sniff_test::panic)]
impl Outside {
    fn impl_scoped(&self) {
        panic!("impl scope");
    }
}

#[deny(sniff_test::panic)]
trait OutsideTrait {
    fn trait_scoped(&self) {
        panic!("trait scope");
    }
}

#[forbid(sniff_test::panic)]
mod forbidden {
    fn forbidden_function() {
        panic!("forbid scope");
    }
}
