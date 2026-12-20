#[deny(sniff_test::panic)]
pub async fn async_root() {
    panic!("panic in the async runtime body");
}

#[deny(sniff_test::panic)]
pub async fn invoked_async_closure() {
    let captured = 7_u8;
    let invoked = async move || {
        let _captured = captured;
        panic!("panic in an invoked async closure");
    };
    invoked().await;
}

// These futures are constructed, but none of their bodies execute.
#[deny(sniff_test::panic)]
pub fn unpolled() {
    let _block = async { panic!("unused block"); };
    let _function = async_root();
    let closure = async || { panic!("unused closure result"); };
    let _result = closure();
}

#[deny(sniff_test::panic)]
pub fn poll_generic(cx: &mut std::task::Context<'_>) {
    #[allow(sniff_test::panic)]
    fn drive<F: std::future::Future>(future: std::pin::Pin<&mut F>, cx: &mut std::task::Context<'_>) {
        let _ = future.poll(cx);
    }
    let mut future = std::pin::pin!(async_root());
    drive(future.as_mut(), cx);
}

#[deny(sniff_test::panic)]
pub fn poll_erased(cx: &mut std::task::Context<'_>) {
    let mut future = std::pin::pin!(async_root());
    let erased: std::pin::Pin<&mut dyn std::future::Future<Output = ()>> = future.as_mut();
    let _ = erased.poll(cx);
}

/// # Panics
/// The future always panics when polled.
#[deny(sniff_test::panic)]
async fn documented() {
    panic!("documented panic");
}

#[deny(sniff_test::panic)]
pub fn unpolled_documented() {
    let _future = documented();
}

#[deny(sniff_test::panic)]
pub async fn await_documented() {
    documented().await;
}

#[deny(sniff_test::panic)]
pub async fn generic_root<T>() {
    let _ = std::marker::PhantomData::<T>;
    async_root().await;
}

unsafe fn unsafe_operation() {}

#[deny(sniff_test::safety)]
pub fn unpolled_safety() {
    let _future = async { unsafe { unsafe_operation(); } };
}

#[deny(sniff_test::safety)]
pub async fn polled_safety() {
    async { unsafe { unsafe_operation(); } }.await;
}
