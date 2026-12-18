use function_item_trust_dep::{invoke, panic_transform};

pub fn direct_function_item_from_untrusted_consumer() {
    invoke(panic_transform);
}

pub fn accepts_selected_item() {
    // PANIC: This call intentionally selects the documented panicking function.
    invoke(panic_transform);
}

pub fn trusted_selection() {
    function_item_trust_dep::select_in_dependency();
}

pub fn application_selects_boxed() {
    function_item_trust_dep::invoke_boxed(panic_transform);
}

pub fn application_selects_borrowed() {
    function_item_trust_dep::invoke_borrowed(panic_transform);
}

pub fn application_selects_through_forwarder() {
    function_item_trust_dep::forward_boxed(panic_transform);
}

pub fn accepts_erased_items() {
    // PANIC: This call intentionally selects the documented panicking function.
    function_item_trust_dep::invoke_boxed(panic_transform);
    // PANIC: This call intentionally selects the documented panicking function.
    function_item_trust_dep::invoke_borrowed(panic_transform);
}
