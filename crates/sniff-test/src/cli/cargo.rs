//! Cargo command orchestration.

use std::io::IsTerminal as _;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sniff_test_core::config::EXAMPLE_MANIFEST;

use super::args::{
    self, BuildScriptTarget, ColorChoice, FrontendAction, FrontendCli, InitCliArgs, SniffTestArgs,
};
use super::explain_index::{ExplainUnit, render_replay_output};
use super::plugin::{
    SNIFF_TEST_ARGS_ENV, SNIFF_TEST_RUN_ID_ENV, driver_path, frontend_args, modify_cargo,
    render_error_chain, validate_manifest,
};

#[must_use]
pub fn cargo_frontend() -> ExitCode {
    match try_cargo_frontend() {
        Ok(exit_code) => exit_code,
        Err(error) => {
            eprintln!("error: {}", render_error_chain(&error));
            ExitCode::FAILURE
        }
    }
}

fn try_cargo_frontend() -> Result<ExitCode> {
    let cli = match FrontendCli::try_parse_env() {
        Ok(cli) => cli,
        Err(error) => {
            let exit_code = error.exit_code();
            let _ = error.print();
            return Ok(ExitCode::from(u8::try_from(exit_code).unwrap_or(2)));
        }
    };
    let mut parsed_args = match cli.into_action() {
        FrontendAction::Run(args) => *args,
        FrontendAction::Init(args) => return run_init(&args),
    };
    parsed_args.reject_json_explanation()?;
    if parsed_args.manifest_path.is_none() {
        parsed_args.manifest_path =
            std::env::var_os(args::MANIFEST_PATH_ENV).map(std::path::PathBuf::from);
    }
    if let Some(path) = &parsed_args.manifest_path {
        validate_manifest(path)?;
    }
    let mut metadata_command = cargo_metadata::MetadataCommand::new();
    metadata_command.other_options(metadata_cargo_args(&parsed_args.cargo_args));
    let metadata = metadata_command
        .exec()
        .context("failed to read Cargo metadata")?;
    let parsed_args = discover_manifest(parsed_args, metadata.workspace_root.as_std_path())?;
    let target_dir = metadata.target_directory.join("sniff-test");
    let mut args = frontend_args(parsed_args, target_dir.as_std_path())?;
    let run_id = workspace_run_id();
    let explain_marker = args.explain.as_ref().map(|_| {
        target_dir
            .join(format!(".sniff-test-explain-{run_id}"))
            .into_std_path_buf()
    });
    args.explain_match_marker.clone_from(&explain_marker);
    let explain_index_dir = target_dir.join("explain-index").into_std_path_buf();
    args.explain_index_dir = Some(explain_index_dir.clone());
    args.workspace_manifests = metadata
        .packages
        .iter()
        .filter(|package| metadata.workspace_members.contains(&package.id))
        .map(|package| -> Result<_> {
            package.manifest_path.canonicalize().with_context(|| {
                format!(
                    "failed to canonicalize workspace manifest {}",
                    package.manifest_path
                )
            })
        })
        .collect::<Result<_>>()?;
    args.build_scripts = metadata
        .packages
        .iter()
        .flat_map(|package| &package.targets)
        .filter(|target| target.is_custom_build())
        .map(|target| -> Result<_> {
            Ok(BuildScriptTarget {
                source_path: target.src_path.canonicalize().with_context(|| {
                    format!("failed to canonicalize build script {}", target.src_path)
                })?,
                crate_name: target.name.replace('-', "_"),
            })
        })
        .collect::<Result<_>>()?;

    let mut cargo = Command::new("cargo");
    // Let this Cargo invocation mark its own primary packages, including
    // when the frontend itself was launched by another Cargo command.
    cargo.env_remove("CARGO_PRIMARY_PACKAGE");
    cargo.args(["check", "--target-dir"]).arg(&target_dir);
    if std::env::var_os("CARGO_VERBOSE").is_some() {
        cargo.arg("-vv");
    }
    cargo.env(
        SNIFF_TEST_ARGS_ENV,
        serde_json::to_string(&args).context("failed to encode driver arguments")?,
    );
    // The workspace callback records this value in rustc dep-info. Changing it
    // makes Cargo revisit workspace units even if one that previously built
    // as a dependency is now a primary package.
    cargo.env(SNIFF_TEST_RUN_ID_ENV, run_id);
    let Ok(config) = super::driver::load_config(&args) else {
        return Ok(ExitCode::FAILURE);
    };
    config.emit_warnings(&args.manifest_path());
    if let (Some(trace_id), Some(marker)) = (&args.explain, &explain_marker)
        && let Some(code) = replay_explanation(&args, trace_id, marker, &explain_index_dir)?
    {
        return Ok(code);
    }
    modify_cargo(&mut cargo, &args, &config)?;
    let status = cargo.status().context("failed to run Cargo")?;
    if let (Some(trace_id), Some(marker)) = (&args.explain, &explain_marker) {
        let found = marker.exists();
        let _ = std::fs::remove_file(marker);
        if status.success() && !found {
            eprintln!("error: trace ID `{trace_id}` was not found in this analysis");
            return Ok(ExitCode::FAILURE);
        }
    }
    let Some(code) = status.code() else {
        return Ok(ExitCode::FAILURE);
    };
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

/// Explain `trace_id` by replaying only the workspace unit that reported it in
/// an earlier run. `None` when no recorded unit reproduces the trace, so the
/// caller analyzes the whole workspace instead.
fn replay_explanation(
    args: &SniffTestArgs,
    trace_id: &str,
    marker: &Path,
    index_dir: &Path,
) -> Result<Option<ExitCode>> {
    let Some((unit, target)) = ExplainUnit::find(index_dir, trace_id) else {
        return Ok(None);
    };
    if unit.manifest_path() != args.manifest_path() {
        return Ok(None);
    }
    let out_dir = index_dir.join("replay");
    std::fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;
    let output = unit
        .replay_command(&driver_path()?, args, target, &out_dir)?
        .stdout(Stdio::inherit())
        .output()
        .context("failed to run sniff-test-driver")?;
    let found = marker.exists();
    let _ = std::fs::remove_file(marker);
    if !found {
        eprintln!(
            "note: the recorded analysis of trace ID `{trace_id}` is stale; analyzing the workspace again"
        );
        return Ok(None);
    }
    let color = match args.color {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        }
    };
    render_replay_output(&output.stderr, color, &mut std::io::stderr().lock())
        .context("failed to write the explanation")?;
    // Exit as `cargo check` would for this unit.
    Ok(Some(if output.status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(101)
    }))
}

fn workspace_run_id() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}-{}", std::process::id(), elapsed.as_nanos())
}

fn run_init(args: &InitCliArgs) -> Result<ExitCode> {
    if args.manifest.exists() && !args.force {
        bail!(
            "{} already exists; pass --force to overwrite it",
            args.manifest.display()
        );
    }

    std::fs::write(&args.manifest, EXAMPLE_MANIFEST)
        .with_context(|| format!("failed to write `{}`", args.manifest.display()))?;

    println!("sniff-test: wrote {}", args.manifest.display());
    Ok(ExitCode::SUCCESS)
}

fn discover_manifest(mut args: SniffTestArgs, workspace_root: &Path) -> Result<SniffTestArgs> {
    if args.manifest_path.is_some() {
        return Ok(args);
    }

    let cwd = std::env::current_dir().context("failed to read current directory")?;
    let mut dir = cwd.as_path();
    loop {
        let candidate = dir.join(sniff_test_core::config::DEFAULT_MANIFEST_FILE);
        if candidate.is_file() {
            args.manifest_path = Some(candidate);
            return Ok(args);
        }
        if dir == workspace_root || !dir.starts_with(workspace_root) {
            break;
        }
        match dir.parent() {
            Some(parent) => dir = parent,
            None => break,
        }
    }

    eprintln!(
        "sniff-test: no {} found between {} and {}; using built-in defaults (public functions plus executable entry point as report roots, panic and safety findings warned)",
        sniff_test_core::config::DEFAULT_MANIFEST_FILE,
        cwd.display(),
        workspace_root.display(),
    );
    Ok(args)
}

pub(crate) fn metadata_cargo_args(cargo_args: &[String]) -> Vec<String> {
    let mut metadata_args = Vec::new();
    let mut iter = cargo_args.iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--manifest-path" | "-m" | "--features" | "-F" | "--filter-platform" | "--color"
            | "--config" | "-Z" => {
                metadata_args.push(arg.clone());
                if let Some(value) = iter.next() {
                    metadata_args.push(value.clone());
                }
            }
            "--all-features" | "--no-default-features" | "--locked" | "--offline" | "--frozen" => {
                metadata_args.push(arg.clone());
            }
            other
                if other.starts_with("--manifest-path=")
                    || other.starts_with("--features=")
                    || other.starts_with("--filter-platform=")
                    || other.starts_with("--color=")
                    || other.starts_with("--config=") =>
            {
                metadata_args.push(arg.clone());
            }
            _ => {}
        }
    }

    metadata_args
}

#[cfg(test)]
mod tests {
    use super::metadata_cargo_args;

    #[test]
    fn metadata_cargo_args_keep_metadata_compatible_options() {
        let args = [
            "--manifest-path",
            "crate/Cargo.toml",
            "-p",
            "selected",
            "--features",
            "dangerous",
            "--offline",
            "--target",
            "wasm32-unknown-unknown",
        ]
        .map(String::from);

        assert_eq!(
            metadata_cargo_args(&args),
            [
                "--manifest-path",
                "crate/Cargo.toml",
                "--features",
                "dangerous",
                "--offline",
            ]
            .map(String::from)
        );
    }
}
