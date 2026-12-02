use function_item_trust_dep::{invoke, panic_transform};

pub fn direct_function_item_from_untrusted_consumer() {
    invoke(panic_transform);
}

pub fn accepts_selected_item() {
    // PANIC: This call intentionally selects the documented panicking function.
    invoke(panic_transform);
}
