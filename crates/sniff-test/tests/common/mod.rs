//! Helpers for CLI integration tests.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::{Mutex, MutexGuard};

static NESTED_CARGO_LOCK: Mutex<()> = Mutex::new(());

pub struct CommandOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn from_output(output: std::process::Output) -> Self {
        Self {
            status: output.status,
            stdout: String::from_utf8(output.stdout).expect("stdout should be utf-8"),
            stderr: String::from_utf8(output.stderr).expect("stderr should be utf-8"),
        }
    }
}

pub fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sniff-test crate should live under crates/sniff-test")
        .to_path_buf()
}

pub fn rustc_sysroot() -> String {
    let rustc = std::env::var_os("RUSTC").map_or_else(|| PathBuf::from("rustc"), PathBuf::from);
    let output = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .unwrap_or_else(|error| {
            panic!("failed to run {} --print sysroot: {error}", rustc.display())
        });

    assert!(
        output.status.success(),
        "command failed: {} --print sysroot\nstdout:\n{}\nstderr:\n{}",
        rustc.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .expect("rustc sysroot output should be utf-8")
        .trim()
        .to_owned()
}

/// Serializes nested Cargo invocations within one integration-test process.
///
/// The outer test harness may otherwise run several Cargo processes against
/// the same package cache, making volatile file-lock status messages leak into
/// test output.
pub fn lock_nested_cargo() -> MutexGuard<'static, ()> {
    NESTED_CARGO_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Prevent the outer `cargo test` package metadata from leaking into fixture
/// runs; the analyzer uses these vars for scope and artifact metadata.
pub fn clean_cargo_package_env(command: &mut Command) {
    command
        .env_remove("CARGO_MANIFEST_PATH")
        .env_remove("CARGO_PRIMARY_PACKAGE")
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_PKG_VERSION");
}

pub fn copy_fixture_dir(source: &Path, destination: &Path) -> io::Result<()> {
    fs::create_dir_all(destination)?;
    let has_cargo_manifest = source.join("Cargo.toml").is_file();
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let source_path = entry.path();
        let file_name = entry.file_name();
        if has_cargo_manifest && kind.is_dir() && file_name == "target" {
            continue;
        }
        let destination_path = destination.join(file_name);
        if kind.is_dir() {
            copy_fixture_dir(&source_path, &destination_path)?;
        } else {
            fs::copy(source_path, destination_path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{copy_fixture_dir, fs};

    #[test]
    fn fixture_copy_excludes_cargo_target_directories() {
        let temp = tempfile::tempdir().expect("temporary directory should be created");
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        let nested = source.join("nested");
        let source_module = source.join("src/target");

        fs::create_dir_all(source.join("target")).expect("root target directory should be created");
        fs::create_dir_all(nested.join("target"))
            .expect("nested target directory should be created");
        fs::create_dir_all(&source_module).expect("source module directory should be created");
        fs::write(source.join("Cargo.toml"), "[workspace]")
            .expect("root manifest should be written");
        fs::write(nested.join("Cargo.toml"), "[workspace]")
            .expect("nested manifest should be written");
        fs::write(source.join("Cargo.lock"), "lockfile")
            .expect("fixture lockfile should be written");
        fs::write(source.join("target/root-cache"), "cache")
            .expect("root target cache should be written");
        fs::write(nested.join("source.rs"), "fn fixture() {}")
            .expect("nested fixture source should be written");
        fs::write(nested.join("target/nested-cache"), "cache")
            .expect("nested target cache should be written");
        fs::write(source_module.join("module.rs"), "pub struct Target;")
            .expect("legitimate target module should be written");

        copy_fixture_dir(&source, &destination).expect("fixture should be copied");

        assert_eq!(
            fs::read_to_string(destination.join("Cargo.lock"))
                .expect("Cargo.lock should remain part of the fixture"),
            "lockfile"
        );
        assert!(destination.join("nested/source.rs").is_file());
        assert!(destination.join("src/target/module.rs").is_file());
        assert!(!destination.join("target").exists());
        assert!(!destination.join("nested/target").exists());
    }
}
