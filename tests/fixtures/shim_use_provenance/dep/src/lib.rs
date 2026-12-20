#[inline(never)]
pub fn callback() { std::hint::black_box(42); }

#[inline(never)]
pub fn invoke<F: FnOnce()>(f: F) { f(); }

#[inline(never)]
pub fn internal_use() {
    let callback: fn() = callback;
    invoke(callback);
}
