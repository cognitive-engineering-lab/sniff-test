//! ```bless
//! case dependency_private_helper_trace
//! ```

pub fn caller(flag: bool) {
    dependency_generic_private_panic::api::<u8>(flag);
}
