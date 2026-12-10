//! ```bless
//! case cargo_manifest_path_forwarding
//! args -- --manifest-path panic_axioms/Cargo.toml
//! cwd ..
//!
//! case compiler_assert_diagnostics
//!
//! case compiler_assert_division_override_uses_umbrella_fallback
//! args --manifest compiler-assert-division-override-uses-umbrella-fallback.toml
//!
//! case compiler_assert_overrides_are_independent
//! args --manifest compiler-assert-overrides-are-independent.toml
//!
//! case panic_axioms
//! ```

pub fn division(total_size: usize, block_count: usize) -> usize {
    total_size / block_count
}

pub fn remainder(total_size: usize, block_size: usize) -> usize {
    total_size % block_size
}

pub fn indexed(values: &[usize], index: usize) -> usize {
    values[index]
}
