use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> std::io::Result<ExitCode> {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/bless.py");
    let status = Command::new("python3")
        .arg(runner)
        .args(std::env::args_os().skip(1))
        .status()?;
    Ok(ExitCode::from(
        status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1),
    ))
}
