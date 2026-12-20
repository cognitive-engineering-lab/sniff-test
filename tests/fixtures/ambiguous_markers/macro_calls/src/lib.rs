fn panic_in_either_branch(first: bool) {
    if first {
        panic!("panic2");
    }
    panic!("boom");
}

#[deny(sniff_test::panic)]
pub fn marked_panic_branches(first: bool) {
    // PANIC: the caller accepts either panic.
    panic_in_either_branch(first);
}

#[deny(sniff_test::panic)]
pub fn unmarked_panic_branches(first: bool) {
    panic_in_either_branch(first);
}
