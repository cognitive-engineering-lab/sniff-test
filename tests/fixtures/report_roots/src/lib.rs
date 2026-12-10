//! ```bless
//! case empty_report_roots_diagnostic
//! args --manifest empty.toml
//!
//! case missing_report_root_diagnostic
//! args --manifest missing.toml
//!
//! case report_roots_all
//! args --manifest all.toml
//!
//! case report_roots_explicit
//! args --manifest explicit.toml
//!
//! case report_roots_public
//! ```

#![allow(dead_code)]

pub fn public_panic() {
    panic!("public root");
}

fn private_panic() {
    panic!("private root");
}
