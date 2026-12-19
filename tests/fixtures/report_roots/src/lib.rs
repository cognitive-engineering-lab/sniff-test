#![allow(dead_code)]

#[deny(sniff_test::panic)]
pub fn public_panic() {
    panic!("public root");
}

fn private_panic() {
    panic!("private root");
}
