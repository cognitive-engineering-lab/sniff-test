//! ```bless
//! case direct_panic
//!
//! case panic_macro_can_be_allowed
//! args --manifest panic-macro-can-be-allowed.toml
//! ```

pub fn direct_panic() {
    panic!("not documented");
}
