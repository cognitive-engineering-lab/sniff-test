pub struct Panicking;

impl Drop for Panicking {
    fn drop(&mut self) {
        panic!("destructor panic");
    }
}

pub struct Wrapper<T>(T);

pub fn implicit_drop() {
    let _value = Some(Wrapper(Panicking));
}

pub fn justified_drop() {
    let _value = Some(Wrapper(Panicking));
    // PANIC: The caller catches this destructor panic.
}

pub unsafe fn explicit_drop(ptr: *mut Option<Wrapper<Panicking>>) {
    unsafe { core::ptr::drop_in_place(ptr) };
}
