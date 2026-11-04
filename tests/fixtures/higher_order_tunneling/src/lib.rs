fn boom() { panic!("callback"); }

/// # Panics
/// Panics unless flag is true.
fn call_hof(f: impl FnOnce(), flag: bool) {
    assert!(flag);
    // PANIC: The consumer cannot justify supplied behavior.
    f();
}

pub fn entry() {
    // PANIC: flag is true.
    call_hof(boom, true);
    // PANIC: flag is true.
    call_hof(|| panic!("closure"), true);
}

pub fn justified_callback() {
    // PANIC: flag is true.
    call_hof(|| {
        // PANIC: This deliberate callback panic is accepted.
        panic!("accepted");
    }, true);
}

/// # Panics
/// This callback deliberately panics.
fn documented() { panic!("documented callback"); }

/// # Panics
/// The flag must be true.
fn forward(f: impl FnOnce()) {
    // PANIC: The flag is true, independently of the callback.
    call_hof(f, true);
}

pub fn nested() {
    // PANIC: The wrapper's flag contract is met.
    forward(boom);
}

pub fn documented_callback() {
    // PANIC: The consumer's flag contract is met.
    call_hof(documented, true);
}

pub fn reused() {
    // PANIC: The flag is true.
    call_hof(boom, true);
    // PANIC: The flag is true.
    call_hof(boom, true);
}

fn accepted() {
    // PANIC: This deliberate callback panic is accepted.
    panic!("accepted function item");
}

pub fn justified_function_item() {
    // PANIC: The flag is true.
    call_hof(accepted, true);
}

fn pair(first: impl FnOnce(), second: impl FnOnce()) {
    first();
    second();
}

pub fn distinct_callbacks() {
    pair(boom, || panic!("second callback"));
}
