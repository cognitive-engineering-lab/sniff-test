#![allow(dead_code)]
#![expect(sniff_test::safety)]

#[expect(sniff_test::panic)]
mod fulfilled {
    fn first() {
        panic!("first");
    }

    fn second() {
        panic!("second");
    }
}

#[expect(sniff_test::panic)]
mod unfulfilled {
    fn safe() {}
}

#[expect(sniff_test::panic)]
mod overridden {
    #[allow(sniff_test::panic)]
    fn locally_allowed() {
        panic!("override");
    }
}
