#![allow(dead_code)]

#[warn(sniff_test::panic)]
fn main() {
    private_helper();
}

fn private_helper() {
    panic!("reachable private helper");
}

fn unused_private() {
    panic!("unused private function");
}

#[warn(sniff_test::panic)]
pub fn unused_public() {
    panic!("unused public function");
}
