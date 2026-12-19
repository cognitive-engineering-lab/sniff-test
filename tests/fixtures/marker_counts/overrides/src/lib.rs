//! ```bless
//! case marker_counts_1
//! args --manifest 1.toml
//!
//! case marker_counts_2
//! args --manifest 2.toml
//!
//! case marker_counts_3
//! args --manifest 3.toml
//! ```

// The override files select source lines in this fixture.
// Keep their ranges in sync when moving code.

#[deny(sniff_test::panic)]
pub fn override_sites(first: usize, second: usize) -> (usize, usize) {
    (12 / first, 24 / second)
}
