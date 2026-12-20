//! ```bless
//! args -- --locked
//! rustflags --cfg tokio_unstable
//! ```

#![allow(unexpected_cfgs)]
use tokio_alias as tokio;
use std::{future::Future, pin::Pin, task::{Context, Poll}};

async fn payload() { panic!("spawn payload"); }
async fn other_payload() { panic!("other payload"); }
/// # Panics
/// The submitted task fails.
async fn documented() { panic!("documented payload"); }
unsafe fn dangerous() {}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_free() { drop(tokio::spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_task() { drop(tokio::task::spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_local() { drop(tokio::task::spawn_local(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_runtime(rt: &tokio::runtime::Runtime) { drop(rt.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_handle(h: &tokio::runtime::Handle) { drop(h.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_local_set(s: &tokio::task::LocalSet) { drop(s.spawn_local(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_set(s: &mut tokio::task::JoinSet<()>) { s.spawn(payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_set_on(s: &mut tokio::task::JoinSet<()>, h: &tokio::runtime::Handle) { s.spawn_on(payload(), h); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_set_local(s: &mut tokio::task::JoinSet<()>) { s.spawn_local(payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_set_local_on(s: &mut tokio::task::JoinSet<()>, l: &tokio::task::LocalSet) { s.spawn_local_on(payload(), l); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_free() { drop(smol::spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_executor(e: &smol::Executor<'static>) { drop(e.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_local_executor(e: &smol::LocalExecutor<'static>) { drop(e.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_static(e: &'static async_executor::StaticExecutor) { drop(e.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_static_local(e: &'static async_executor::StaticLocalExecutor) { drop(e.spawn(payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn nested() { drop(tokio::spawn(async { drop(smol::spawn(payload())); })); }
fn submit<F: Future<Output = ()> + Send + 'static>(f: F) { drop(tokio::spawn(f)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn generic_wrapper() { submit(payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn own_contract() { drop(tokio::spawn(documented())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn safety() { drop(tokio::spawn(async { unsafe { dangerous(); } })); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn unpolled() { drop(payload()); }
fn spawn<F: Future>(_: F) {}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn unrelated() { spawn(payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn separate() { drop(tokio::spawn(other_payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_known() {
    let f: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(payload());
    drop(tokio::spawn(f));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_unknown(f: Pin<Box<dyn Future<Output = ()> + Send>>) { drop(tokio::spawn(f)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_mixed(f: Pin<Box<dyn Future<Output = ()> + Send>>, choose: bool) {
    let known: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(payload());
    drop(tokio::spawn(if choose { f } else { known }));
}
struct Custom;
impl Future for Custom {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> { panic!("custom poll"); }
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn custom_future() { drop(tokio::spawn(Custom)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn concrete_boxed() { drop(tokio::spawn(Box::pin(payload()))); }

#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_builder_spawn() { let _ = tokio::task::Builder::new().spawn(payload()); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_builder_spawn_on(h: &tokio::runtime::Handle) { let _ = tokio::task::Builder::new().spawn_on(payload(), h); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_builder_spawn_local() { let _ = tokio::task::Builder::new().spawn_local(payload()); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_builder_spawn_local_on(l: &tokio::task::LocalSet) { let _ = tokio::task::Builder::new().spawn_local_on(payload(), l); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_builder_spawn(s: &mut tokio::task::JoinSet<()>) { let _ = s.build_task().spawn(payload()); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_builder_spawn_on(s: &mut tokio::task::JoinSet<()>, h: &tokio::runtime::Handle) { let _ = s.build_task().spawn_on(payload(), h); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_builder_spawn_local(s: &mut tokio::task::JoinSet<()>) { let _ = s.build_task().spawn_local(payload()); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_join_builder_spawn_local_on(s: &mut tokio::task::JoinSet<()>, l: &tokio::task::LocalSet) { let _ = s.build_task().spawn_local_on(payload(), l); }
#[cfg(tokio_unstable)]
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_local_runtime(rt: &tokio::runtime::LocalRuntime) { drop(rt.spawn_local(payload())); }

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn justified() {
    let future = payload();
    // PANIC: Both the runtime context and the submitted task's failure are intentional.
    let task = tokio::spawn(future);
    drop(task);
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn unpolled_documented() { drop(documented()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_separate() {
    let f: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(other_payload());
    drop(tokio::spawn(f));
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_forwarded() {
    let f: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(payload());
    submit(f);
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn two_tasks() {
    let first = tokio::spawn(payload());
    let second = tokio::spawn(other_payload());
    drop((first, second));
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn boxed_alternatives(choose: bool) {
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = if choose {
        Box::pin(payload())
    } else {
        Box::pin(other_payload())
    };
    drop(tokio::spawn(future));
}

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_safety() {
    drop(smol::spawn(async { unsafe { dangerous(); } }));
}

fn thread_payload() { panic!("thread payload"); }
fn other_thread_payload() { panic!("other thread payload"); }
/// # Panics
/// The thread payload fails.
fn documented_thread() { panic!("documented thread payload"); }

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_free() { drop(std::thread::spawn(|| thread_payload())); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_builder() { let _ = std::thread::Builder::new().spawn(|| thread_payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_scoped<'scope, 'env>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    borrowed: &'scope str,
) {
    scope.spawn(move || { let _ = borrowed.len(); thread_payload(); });
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_builder_scoped<'scope, 'env>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    borrowed: &'scope str,
) {
    let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
        let _ = borrowed.len();
        thread_payload();
    });
}
fn submit_thread<F: FnOnce() + Send + 'static>(f: F) { drop(std::thread::spawn(f)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_generic_wrapper() { submit_thread(|| thread_payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_unknown<F: FnOnce() + Send + 'static>(f: F) { drop(std::thread::spawn(f)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_function_item() { drop(std::thread::spawn(thread_payload)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_safety() { drop(std::thread::spawn(|| unsafe { dangerous(); })); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_contract() { drop(std::thread::spawn(documented_thread)); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_nested() {
    drop(std::thread::spawn(|| { drop(std::thread::spawn(thread_payload)); }));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_justified() {
    // PANIC: Thread creation and the payload's failure are intentional.
    let handle = std::thread::spawn(thread_payload);
    drop(handle);
}
fn ignore_closure<F: FnOnce()>(_: F) {}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_unsubmitted() { ignore_closure(|| thread_payload()); }
mod unrelated_thread_api {
    pub fn spawn<F: FnOnce()>(_: F) {}
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_unrelated() { unrelated_thread_api::spawn(|| thread_payload()); }
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn two_threads() {
    let first = std::thread::spawn(thread_payload);
    let second = std::thread::spawn(other_thread_payload);
    drop((first, second));
}

// Exercise payload panics and coroutine resume assertions on different polling paths.
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn tokio_protocol() {
    drop(tokio::spawn(async {
        tokio::task::yield_now().await;
        let result: Result<(), &str> = Err("payload");
        result.unwrap();
        assert!(std::hint::black_box(false));
    }));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn smol_protocol() {
    drop(smol::spawn(async {
        std::future::pending::<()>().await;
        panic!("payload");
    }));
}
async fn completes() {
    std::future::ready(()).await;
}
fn manual_poll() {
    let mut future = std::pin::pin!(completes());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let _ = future.as_mut().poll(&mut cx);
    let _ = future.as_mut().poll(&mut cx);
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn manual_protocol() {
    manual_poll();
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn spawned_manual_protocol() {
    drop(tokio::spawn(async {
        manual_poll();
    }));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn thread_manual_protocol() {
    drop(std::thread::spawn(manual_poll));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn spawned_completes() {
    drop(tokio::spawn(completes()));
}
#[warn(sniff_test::panic, sniff_test::safety)]
pub fn mixed_protocol() {
    drop(tokio::spawn(completes()));
    manual_poll();
}
