#[deny(sniff_test::panic)]
pub fn basic_closure_panics() {
    let panic = || panic!("called closure");
    calls_fn(panic);
}

fn calls_fn(function: impl Fn() -> i32) -> i32 {
    function()
}
