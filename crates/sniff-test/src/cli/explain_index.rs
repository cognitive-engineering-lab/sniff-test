//! What a normal run records about each workspace unit, so `--explain` can
//! replay only the unit that reported a trace ID instead of the whole workspace.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::args::{ExplainTarget, SniffTestArgs};
use super::plugin::{SNIFF_TEST_ARGS_ENV, SNIFF_TEST_RUN_ID_ENV};

const TOOL_STAMP: &str = env!("SNIFF_TEST_SOURCE_STAMP");

/// One workspace unit's rustc invocation and the trace IDs it reported.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ExplainUnit {
    tool: String,
    cwd: PathBuf,
    /// Arguments after the `rustc` path Cargo passed to the wrapper.
    rustc_args: Vec<String>,
    env: BTreeMap<String, String>,
    args: SniffTestArgs,
    traces: BTreeMap<String, ExplainTarget>,
}

impl ExplainUnit {
    /// `env_names` are the variables the compilation read, beyond Cargo's own.
    pub(crate) fn new(
        rustc_args: &[String],
        env_names: impl IntoIterator<Item = String>,
        args: &SniffTestArgs,
        traces: BTreeMap<String, ExplainTarget>,
    ) -> Result<Self> {
        let mut env = std::env::vars()
            .filter(|(name, _)| {
                (name.starts_with("CARGO_") && name != "CARGO_MAKEFLAGS") || name == "OUT_DIR"
            })
            .collect::<BTreeMap<_, _>>();
        for name in env_names {
            if let Ok(value) = std::env::var(&name) {
                env.insert(name, value);
            }
        }
        // A replay supplies its own analysis arguments.
        env.remove(SNIFF_TEST_ARGS_ENV);
        env.remove(SNIFF_TEST_RUN_ID_ENV);
        let mut args = args.clone();
        args.explain = None;
        args.explain_match_marker = None;
        args.explain_target = None;
        Ok(Self {
            tool: TOOL_STAMP.to_owned(),
            cwd: std::env::current_dir().context("failed to read the working directory")?,
            rustc_args: rustc_args.to_owned(),
            env,
            args,
            traces,
        })
    }

    /// Replace this unit's previous record. `key` identifies the unit across runs.
    pub(crate) fn write(&self, dir: &Path, key: u64) -> Result<()> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
        let path = dir.join(format!("{key:016x}.json"));
        let temporary = dir.join(format!("{key:016x}.json.{}", std::process::id()));
        let source = serde_json::to_string(self).context("failed to encode explain record")?;
        std::fs::write(&temporary, source)
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        std::fs::rename(&temporary, &path)
            .with_context(|| format!("failed to write {}", path.display()))
    }

    /// The most recently recorded unit that reported `id` with this tool build.
    pub(crate) fn find(dir: &Path, id: &str) -> Option<(Self, ExplainTarget)> {
        let mut records = std::fs::read_dir(dir)
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
            .collect::<Vec<_>>();
        records.sort_by_key(|record| std::cmp::Reverse(record.0));
        records.into_iter().find_map(|(_, path)| {
            let unit: Self = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
            let target = unit.traces.get(id)?.clone();
            (unit.tool == TOOL_STAMP).then_some((unit, target))
        })
    }

    /// Run the driver on this unit alone, explaining `id` at `target`.
    pub(crate) fn replay_command(
        &self,
        driver: &Path,
        explain: &SniffTestArgs,
        target: ExplainTarget,
        out_dir: &Path,
    ) -> Result<Command> {
        let mut args = self.args.clone();
        args.explain.clone_from(&explain.explain);
        args.explain_match_marker
            .clone_from(&explain.explain_match_marker);
        args.explain_target = Some(target);
        args.explain_index_dir = None;
        let mut command = Command::new(driver);
        command
            .arg("rustc")
            .args(replay_rustc_args(&self.rustc_args, out_dir))
            .current_dir(&self.cwd)
            .envs(&self.env)
            .env(
                SNIFF_TEST_ARGS_ENV,
                serde_json::to_string(&args).context("failed to encode driver arguments")?,
            );
        Ok(command)
    }
}

/// Cargo's rustc arguments with the output and incremental directories
/// moved aside, so a replay leaves Cargo's build state untouched. Everything
/// else stays, including the JSON message flags: some are tracked options, and
/// changing them would change the SVH that keys this unit's cached facts.
fn replay_rustc_args(args: &[String], out_dir: &Path) -> Vec<String> {
    let incremental = format!("incremental={}", out_dir.join("incremental").display());
    let mut replayed = Vec::with_capacity(args.len());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--out-dir" {
            args.next();
            replayed.extend([arg.clone(), out_dir.display().to_string()]);
        } else if arg.starts_with("--out-dir=") {
            replayed.push(format!("--out-dir={}", out_dir.display()));
        } else if arg == "-C"
            && args
                .as_slice()
                .first()
                .is_some_and(|value| value.starts_with("incremental="))
        {
            args.next();
            replayed.extend([arg.clone(), incremental.clone()]);
        } else if arg.starts_with("-Cincremental=") {
            replayed.push(format!("-C{incremental}"));
        } else {
            replayed.push(arg.clone());
        }
    }
    replayed
}

/// Print a replay's rustc output as Cargo would: the rendered text of each
/// JSON diagnostic, without ANSI styling unless `color`. Other JSON messages
/// (artifacts, unused externs, future-incompatibility reports) are Cargo's
/// bookkeeping; anything that is not JSON is printed unchanged.
pub(crate) fn render_replay_output(stderr: &[u8], color: bool, out: &mut impl Write) -> Result<()> {
    for line in String::from_utf8_lossy(stderr).lines() {
        let Ok(message) = serde_json::from_str::<serde_json::Value>(line) else {
            writeln!(out, "{line}")?;
            continue;
        };
        if message["$message_type"] != "diagnostic" {
            continue;
        }
        if let Some(rendered) = message["rendered"].as_str() {
            if color {
                write!(out, "{rendered}")?;
            } else {
                write!(out, "{}", strip_ansi(rendered))?;
            }
        }
    }
    Ok(())
}

/// Remove ANSI SGR sequences (`ESC [ ... m`).
fn strip_ansi(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.as_str().starts_with('[') {
            chars.by_ref().find(|&ch| ch == 'm');
        } else {
            plain.push(ch);
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{render_replay_output, replay_rustc_args};

    #[test]
    fn replay_moves_cargo_build_state_aside() {
        let args = [
            "--crate-name",
            "demo",
            "--error-format=json",
            "--json=diagnostic-rendered-ansi,future-incompat",
            "-C",
            "incremental=/target/incremental",
            "-Cincremental=/target/incremental",
            "--out-dir",
            "/target/deps",
            "-C",
            "metadata=abc",
        ]
        .map(String::from);
        assert_eq!(
            replay_rustc_args(&args, Path::new("/replay")),
            [
                "--crate-name",
                "demo",
                "--error-format=json",
                "--json=diagnostic-rendered-ansi,future-incompat",
                "-C",
                "incremental=/replay/incremental",
                "-Cincremental=/replay/incremental",
                "--out-dir",
                "/replay",
                "-C",
                "metadata=abc",
            ]
        );
    }

    #[test]
    fn replay_output_prints_rendered_diagnostics_only() {
        let stderr = concat!(
            r#"{"$message_type":"diagnostic","rendered":"\u001b[1mwarning\u001b[0m: demo\n"}"#,
            "\n",
            r#"{"$message_type":"artifact","artifact":"/target/libdemo.rmeta"}"#,
            "\n",
            "error: plain text\n",
        );
        let mut plain = Vec::new();
        render_replay_output(stderr.as_bytes(), false, &mut plain).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "warning: demo\nerror: plain text\n"
        );
        let mut colored = Vec::new();
        render_replay_output(stderr.as_bytes(), true, &mut colored).unwrap();
        assert!(
            String::from_utf8(colored)
                .unwrap()
                .starts_with("\u{1b}[1mwarning")
        );
    }
}
