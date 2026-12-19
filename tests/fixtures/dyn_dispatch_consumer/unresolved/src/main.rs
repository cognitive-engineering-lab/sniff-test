//! ```bless
//! case dyn_dispatch_unresolved
//!
//! case dyn_dispatch_unresolved_deny
//! args --manifest unresolved-deny.toml
//!
//! case dyn_dispatch_unresolved_warn
//! args --manifest unresolved-warn.toml
//! ```

use dyn_dispatch_dep::{Runner, drive};

#[warn(sniff_test::panic, sniff_test::safety)]
pub fn unresolved(value: &dyn Runner) { drive(value); }

fn main() {}
