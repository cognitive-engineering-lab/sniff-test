//! ```bless
//! args -e panic
//!
//! case report_root_macros_forbid_override
//! args -e panic -- --example forbid_override
//!
//! case report_root_macros_invalid_effect
//! args -e panic -- --example invalid_effect
//! rustflags -Aunknown_lints
//! ```

#[sniff_test::warn(panic)]
pub fn warned() {
    panic!("warned");
}

#[sniff_test::warn(panic, safety)]
pub fn explicit() {
    panic!("explicit");
}

#[sniff_test::deny(panic)]
pub mod denied {
    pub fn inherited() {
        panic!("inherited");
    }

    #[sniff_test::allow(panic)]
    pub fn suppressed() {
        panic!("suppressed");
    }
}

#[sniff_test::forbid(panic)]
pub fn forbidden() {
    panic!("forbidden");
}

#[sniff_test::expect(panic)]
pub fn fulfilled() {
    panic!("fulfilled");
}

#[sniff_test::expect(panic)]
pub fn unfulfilled() {}

pub fn untagged() {
    panic!("untagged");
}

#[sniff_test::warn(panic, safety)]
#[sniff_test::warn(allocation, file)]
pub fn stacked() {
    panic!("stacked");
}

#[sniff_test::panic]
#[sniff_test::safety]
#[sniff_test::allocation]
#[sniff_test::file]
pub fn shorthand() {
    panic!("shorthand");
}

fn main() {}
