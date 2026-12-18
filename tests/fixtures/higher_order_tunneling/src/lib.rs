fn boom() { panic!("callback"); }

/// # Panics
/// Panics if `flag` is true.
pub fn example(flag: bool) {
    if flag {
        // PANIC: By assumption.
        boom();
    }
}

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

fn capture(f: impl FnMut()) {
    let mut f = f;
    let mut invoke = || f();
    invoke();
}

pub fn captured_callback() {
    capture(documented);
}

pub fn justified_capture() {
    // PANIC: The supplied callback panic is accepted here.
    capture(documented);
}

struct Handler(Box<dyn Fn()>);

/// # Panics
/// Panics if the stored handler panics.
fn run_handler(handler: Handler) {
    (handler.0)();
}

pub fn stored_callback() {
    run_handler(Handler(Box::new(documented)));
}

pub fn open_stored_callback() {
    let handler = Handler(Box::new(documented));
    (handler.0)();
}

fn invoke_erased<F: Fn() + ?Sized>(callback: &F) {
    // PANIC: The adapter cannot justify an arbitrary callback.
    callback();
}

pub fn supplied_erased() {
    let callback: &dyn Fn() = &documented;
    invoke_erased(callback);
}

pub fn justified_erased() {
    let callback: &dyn Fn() = &documented;
    // PANIC: The supplied callback panic is accepted here.
    invoke_erased(callback);
}

fn invoke_boxed(callback: Box<dyn Fn()>) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback();
}

pub fn justified_boxed() {
    // PANIC: The selected callback panic is accepted here.
    invoke_boxed(Box::new(documented));
}

fn forward_boxed(callback: Box<dyn Fn()>) {
    // PANIC: Forwarding does not select the callback.
    invoke_boxed(callback);
}

pub fn supplied_boxed() {
    forward_boxed(Box::new(documented));
}

fn invoke_second(_first: &dyn Fn(), second: &dyn Fn()) {
    invoke_erased(second);
}

fn forward_erased(callback: &dyn Fn()) {
    let unrelated: &dyn Fn() = &documented;
    // PANIC: The unrelated coercion does not supply this callback.
    invoke_second(unrelated, callback);
}

pub fn forwarded_erased() {
    forward_erased(&documented);
}

fn invoke_by_value<F: Fn()>(callback: F) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback();
}

pub fn supplied_ref_boxed() {
    let callback: Box<dyn Fn()> = Box::new(documented);
    invoke_by_value(&callback);
}

pub fn justified_ref_boxed() {
    let callback: Box<dyn Fn()> = Box::new(documented);
    // PANIC: The chosen callback panic is accepted here.
    invoke_by_value(&callback);
}

// Locally erased closures. Each case uses its own `dyn Fn` signature, so every
// dispatch has exactly one candidate.

/// # Panics
/// This callback deliberately panics.
fn documented_with<T>(_: T) { panic!("documented argument callback"); }

fn invoke_u8(callback: &dyn Fn(u8)) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

pub fn supplied_closure() {
    let callback: &dyn Fn(u8) = &|x| documented_with(x);
    invoke_u8(callback);
}

fn invoke_u16(callback: &dyn Fn(u16)) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

pub fn justified_closure() {
    let callback: &dyn Fn(u16) = &|x| documented_with(x);
    // PANIC: The chosen closure panic is accepted here.
    invoke_u16(callback);
}

fn invoke_u32(callback: Box<dyn Fn(u32)>) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

pub fn justified_boxed_closure() {
    // PANIC: The chosen closure panic is accepted here.
    invoke_u32(Box::new(|x| documented_with(x)));
}

fn invoke_i8(callback: &dyn Fn(i8)) {
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

fn wrap_forwarded(callback: &dyn Fn(i16)) {
    let wrapped: &dyn Fn(i8) = &|x| callback(x.into());
    // PANIC: Wrapping selects the closure, not the callback it captures.
    invoke_i8(wrapped);
}

pub fn wrapped_supplier() {
    wrap_forwarded(&documented_with::<i16>);
}

pub fn justified_wrapped_supplier() {
    // PANIC: The original callback is accepted here.
    wrap_forwarded(&documented_with::<i16>);
}

pub fn justified_local_field() {
    let handler = Handler(Box::new(documented));
    // PANIC: This local handler was chosen here.
    (handler.0)();
}

struct Routes<'a> {
    handlers: (&'a dyn Fn(u64), &'a dyn Fn(u64)),
}

fn select_route(routes: Routes<'_>) {
    // PANIC: A consumer cannot justify the supplied first handler.
    (routes.handlers.0)(0);
}

fn reverse_routes(routes: Routes<'_>) {
    let (first, second) = routes.handlers;
    // PANIC: Rearranging the handlers does not select a callback.
    select_route(Routes { handlers: (second, first) });
}

fn forward_routes(routes: Routes<'_>) {
    reverse_routes(routes);
}

fn build_routes(callback: &dyn Fn(u64)) {
    // PANIC: Only the first handler was chosen here.
    forward_routes(Routes { handlers: (&documented_with::<u64>, callback) });
}

pub fn projected_supplier() {
    build_routes(&documented_with::<u64>);
}

pub fn justified_projected_supplier() {
    // PANIC: The supplied handler is accepted here.
    build_routes(&documented_with::<u64>);
}

fn overwrite_route(mut routes: Routes<'_>) {
    routes.handlers.0 = &documented_with::<u64>;
    // PANIC: The replacement was selected locally.
    select_route(routes);
}

pub fn justified_overwrite() {
    overwrite_route(Routes { handlers: (&documented_with::<u64>, &documented_with::<u64>) });
}

fn invoke_i32(callback: &dyn Fn(i32)) {
    // PANIC: This consumer cannot justify the captures.
    callback(0);
}

fn capture_pair(callback: &dyn Fn(i64)) {
    let local: &dyn Fn(i64) = &documented_with::<i64>;
    let wrapped = |x: i32| {
        local(x.into());
        callback(x.into());
    };
    // PANIC: Only the local capture is accepted here.
    invoke_i32(&wrapped);
}

pub fn second_capture_supplier() {
    capture_pair(&documented_with::<i64>);
}

pub fn justified_second_capture() {
    // PANIC: The forwarded capture is accepted here.
    capture_pair(&documented_with::<i64>);
}

fn choose_callback(flag: bool, first: &dyn Fn(u128), second: &dyn Fn(u128)) {
    let chosen = if flag { first } else { second };
    // PANIC: There is no unique supplier at this merge.
    chosen(0);
}

pub fn ambiguous_supplier(flag: bool) {
    choose_callback(flag, &documented_with::<u128>, &documented_with::<u128>);
}

fn erase_borrowed<F: Fn(usize)>(f: F) {
    let callback = &f as &dyn Fn(usize);
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

pub fn supplied_generic_borrowed() {
    erase_borrowed(documented_with::<usize>);
}

pub fn justified_generic_borrowed() {
    // PANIC: The supplied callback panic is accepted here.
    erase_borrowed(documented_with::<usize>);
}

fn erase_boxed<T, F: Fn(isize)>(_: T, f: F) {
    let callback = Box::new(f) as Box<dyn Fn(isize)>;
    // PANIC: The consumer cannot justify the supplied callback.
    callback(0);
}

fn forward_generic_boxed<F: Fn(isize)>(f: F) {
    erase_boxed((), f);
}

pub fn supplied_generic_boxed() {
    forward_generic_boxed(documented_with::<isize>);
}

pub fn justified_generic_boxed() {
    // PANIC: The supplied callback panic is accepted here.
    forward_generic_boxed(documented_with::<isize>);
}

// Both suppliers share the same dispatch target and folded Box::call adapter.
pub fn trusted_boxed_supplier() {
    trusted_callbacks::select();
}

pub fn trusted_boxed_forwarder() {
    trusted_callbacks::forward(trusted_callbacks::documented);
}

pub fn justified_trusted_boxed_forwarder() {
    // PANIC: The supplier accepts the callback panic for true.
    trusted_callbacks::forward(trusted_callbacks::documented);
}
