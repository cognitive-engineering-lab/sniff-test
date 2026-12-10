//! Executable plumbing for the sniff-test Cargo/rustc integration.

mod args;
mod cargo;
mod config_diagnostic;
mod driver;
mod explain_index;
mod lints;
mod plugin;

pub use self::plugin::driver_main;

pub use self::cargo::cargo_frontend;
