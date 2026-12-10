//! ```bless
//! case cli_source_crates_override
//! args --manifest cli-source-crates-override.toml -e safety --source-crate dependency_safety
//!
//! case dependency_safety
//!
//! case dependency_safety_diagnostics
//!
//! case source_crates_concrete_dependency
//! args --manifest source-crates-concrete-dependency.toml -e safety
//!
//! case source_crates_empty
//! args --manifest cli-source-crates-override.toml -e safety
//! ```

pub fn read_dependency(pointer: *const u8) -> u8 {
    dependency_safety::read_byte(pointer)
}

pub fn read_dependency_again(pointer: *const u8) -> u8 {
    dependency_safety::read_byte(pointer)
}

pub fn read_documented_dependency(pointer: *const u8) -> u8 {
    dependency_safety::read_documented(pointer)
}
