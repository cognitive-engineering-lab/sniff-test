// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

#[allow(dead_code)]
#[deny(sniff_test::panic)]
fn ambiguous(first: usize, second: usize) {
    let _ = 12 / first;
    let _ = 24 / second;
}
