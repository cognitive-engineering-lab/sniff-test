fn boom() { panic!("callback"); }

/// # Panics
/// Panics unless flag is true.
fn call_hof(f: impl FnOnce(), flag: bool) {
    assert!(flag);
    // PANIC: The consumer cannot justify supplied behavior.
    f();
}

pub fn entry() {
    // PANIC: The flag is true.
    // PANIC: The chosen callback panic is accepted.
    call_hof(boom, true);
    // PANIC: The flag is true.
    // PANIC: The chosen callback panic is accepted.
    call_hof(|| panic!("closure"), true);
}

pub fn justified_callback() {
    // PANIC: The flag is true.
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
    // PANIC: The flag contract is satisfied.
    // PANIC: The selected callback deliberately panics.
    forward(boom);
}

pub fn documented_callback() {
    // PANIC: The flag is true.
    // PANIC: The documented callback panic is accepted.
    call_hof(documented, true);
}

pub fn reused() {
    // PANIC: The callback panic is accepted.
    // PANIC: The flag is true.
    call_hof(boom, true);
    // PANIC: The callback panic is accepted.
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

pub fn open_callback() {
    forward(|| boom());
}

fn supplies_callback() {
    forward(|| boom());
}

pub fn justified_upstream() {
    // PANIC: The forwarder meets its flag contract.
    // PANIC: This operation deliberately runs the panicking callback.
    supplies_callback();
}

/// # Panics
/// Invokes a callback that can panic.
fn documented_supplier() {
    forward(|| boom());
}

pub fn open_supplier_contract() {
    documented_supplier();
}

pub fn accepted_supplier_contract() {
    // PANIC: This caller accepts the supplier's documented panic.
    documented_supplier();
}

fn forward_with_own_item(f: impl FnOnce()) {
    // PANIC: Only the explicitly selected second callback is justified here.
    pair(f, boom);
}

pub fn same_item_in_both_slots() {
    forward_with_own_item(boom);
}

/// # Panics
/// The supplied callback can panic.
fn documented_upstream() {
    supplies_callback();
}

pub fn open_upstream_contract() {
    documented_upstream();
}
