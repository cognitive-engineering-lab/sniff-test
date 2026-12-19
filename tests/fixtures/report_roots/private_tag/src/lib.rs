#![allow(dead_code)]

pub fn public_panic() {
    panic!("public root");
}

#[deny(sniff_test::panic)]
fn private_panic() {
    panic!("private root");
}
