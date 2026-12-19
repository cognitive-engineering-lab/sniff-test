//! ```bless
//! case panic_axioms
//!
//! case rustflags_env_does_not_disable_analysis
//! rustflags --cfg sniff_test_cli_user_flag
//! ```

#[deny(sniff_test::panic)]
pub fn division(total_size: usize, block_count: usize) -> usize {
    total_size / block_count
}

#[deny(sniff_test::panic)]
pub fn remainder(total_size: usize, block_size: usize) -> usize {
    total_size % block_size
}

#[deny(sniff_test::panic)]
pub fn indexed(values: &[usize], index: usize) -> usize {
    values[index]
}
