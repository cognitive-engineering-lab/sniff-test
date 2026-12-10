#![feature(rustc_private)]

mod common;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sniff_test_core::artifact_cache::CACHE_FORMAT_VERSION;

use common::{
    CommandOutput, clean_cargo_package_env, copy_fixture_dir, lock_nested_cargo, repo_root,
    rustc_sysroot,
};

struct Case {
    working_dir: Option<&'static str>,
    config_append: &'static str,
    args: &'static [&'static str],
    rustflags: Option<&'static str>,
}

fn run_fixture_copy(root: &Path, args: &[&str]) -> CommandOutput {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    clean_cargo_package_env(&mut command);
    CommandOutput::from_output(
        command
            .current_dir(root)
            .args(args)
            .args(["--color", "never"])
            .output()
            .unwrap(),
    )
}

fn trace_ids(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("warning: [")
                .or_else(|| line.strip_prefix("error: ["))?;
            Some(rest.split_once(']')?.0.to_owned())
        })
        .collect()
}

/// An `assert!` inside a macro from another crate is the panic source itself:
/// each generated function's assertion is reported at its own line in the
/// macro definition, not at the expanding `impl_wrap!` call.
#[test]
fn dependency_macro_expansions_share_one_trace_id() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("macro_expansions");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/dependency_macro_expansions"),
        &workspace,
    )
    .unwrap();
    let app = workspace.join("app");
    let _guard = lock_nested_cargo();

    let first = run_fixture_copy(&app, &["-e", "panic"]);
    assert!(first.status.success(), "{}", first.stderr);
    let ids = trace_ids(&first.stderr);
    assert_eq!(ids.len(), 1, "{}", first.stderr);

    let explained = run_fixture_copy(&app, &["-e", "panic", "--explain", &ids[0]]);
    assert!(explained.status.success(), "{}", explained.stderr);
    assert_eq!(trace_ids(&explained.stderr), ids);
    let steps = explained
        .stderr
        .lines()
        .filter(|line| line.starts_with("note: execution path "))
        .collect::<Vec<_>>();
    assert_eq!(steps.len(), 6, "{}", explained.stderr);
    assert!(
        steps
            .iter()
            .all(|step| step.contains(" path 1/2, ") || step.contains(" path 2/2, ")),
        "{}",
        explained.stderr
    );
    for expansion in ["left", "right"] {
        assert!(
            steps
                .iter()
                .any(|step| step.ends_with(&format!("`both` --direct-call-> `{expansion}`"))),
            "{}",
            explained.stderr
        );
    }
}

#[test]
fn explain_lists_every_execution_path_of_one_diagnostic() {
    const HINT: &str =
        "note: run `cargo sniff-test -e panic --explain <trace-id>` to list every execution path";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("diamond");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/obligation_diamond"),
        &root,
    )
    .unwrap();
    let _guard = lock_nested_cargo();

    let first = run_fixture_copy(&root, &["-e", "panic"]);
    assert!(first.status.success(), "{}", first.stderr);
    let ids = trace_ids(&first.stderr);
    assert_eq!(ids.len(), 1, "{}", first.stderr);
    let id = &ids[0];
    assert!(id.len() == 10 && id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(first.stderr.matches(HINT).count(), 1, "{}", first.stderr);
    assert_eq!(
        trace_ids(&run_fixture_copy(&root, &["-e", "panic"]).stderr),
        ids
    );

    // Merged propagation reports the diamond once; explaining it skips that
    // merge and shows both arms through `join`.
    let explained = run_fixture_copy(&root, &["-e", "panic", "--explain", id]);
    assert!(explained.status.success(), "{}", explained.stderr);
    assert_eq!(trace_ids(&explained.stderr), ids);
    assert!(!explained.stderr.contains(HINT), "{}", explained.stderr);
    let steps = explained
        .stderr
        .lines()
        .filter(|line| line.starts_with("note: execution path "))
        .collect::<Vec<_>>();
    assert_eq!(steps.len(), 8, "{}", explained.stderr);
    for arm in ["left", "right"] {
        assert!(
            steps
                .iter()
                .any(|step| step.ends_with(&format!("`join` --direct-call-> `{arm}`"))),
            "{}",
            explained.stderr
        );
    }
    assert!(
        steps
            .iter()
            .all(|step| step.contains(" path 1/2, ") || step.contains(" path 2/2, "))
    );

    let missing = run_fixture_copy(&root, &["-e", "panic", "--explain", "deadbeef00"]);
    assert!(!missing.status.success());
    assert!(
        missing
            .stderr
            .contains("error: trace ID `deadbeef00` was not found in this analysis"),
        "{}",
        missing.stderr
    );
    let malformed = run_fixture_copy(&root, &["--explain", "deadbeef"]);
    assert!(!malformed.status.success());
    assert!(
        malformed
            .stderr
            .contains("trace ID must be exactly 10 hexadecimal characters"),
        "{}",
        malformed.stderr
    );
    let json = run_fixture_copy(&root, &["--explain", id, "--message-format", "json"]);
    assert!(!json.status.success());
    assert!(
        json.stderr
            .contains("--explain requires human diagnostic output"),
        "{}",
        json.stderr
    );
}

#[test]
fn explain_selects_one_report_root_and_keeps_its_lint_level() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("aggregation");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_aggregation"),
        &root,
    )
    .unwrap();
    let _guard = lock_nested_cargo();
    // The fixture denies panic operations, so each root's diagnostic is an error.
    let report = run_fixture_copy(&root, &["-e", "panic"]);
    assert_eq!(report.status.code(), Some(101), "{}", report.stderr);
    let ids = trace_ids(&report.stderr);
    assert_eq!(ids.len(), 2, "{}", report.stderr);
    assert_ne!(ids[0], ids[1]);

    let explained = run_fixture_copy(&root, &["-e", "panic", "--explain", &ids[1]]);
    assert_eq!(explained.status.code(), Some(101), "{}", explained.stderr);
    assert_eq!(trace_ids(&explained.stderr), [ids[1].clone()]);
    assert!(
        explained.stderr.contains(&format!("error: [{}]", ids[1])),
        "{}",
        explained.stderr
    );
    assert!(
        explained.stderr.contains("execution path 1/1, step 1/"),
        "{}",
        explained.stderr
    );
}

/// After a run reports a trace ID, `--explain` replays only the workspace
/// unit that reported it: no package is checked again. Edits that change the
/// trace fall back to analyzing the whole workspace.
#[test]
fn explain_replays_the_reporting_unit_of_a_previous_run() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/local_justification"),
        &root,
    )
    .unwrap();
    let _guard = lock_nested_cargo();
    let report = run_fixture_copy(&root, &["--message-format", "json"]);
    assert!(report.status.success(), "{}", report.stderr);
    let traces = report
        .stdout
        .lines()
        .flat_map(|line| {
            let report: serde_json::Value = serde_json::from_str(line).unwrap();
            report["findings"].as_array().unwrap().clone()
        })
        .filter_map(|finding| {
            Some((
                finding["trace-id"].as_str()?.to_owned(),
                finding["root"].as_str()?.to_owned(),
            ))
        })
        .collect::<Vec<_>>();
    for root_path in ["helper::wrapper", "local_sites::direct_macro"] {
        let (id, _) = traces
            .iter()
            .find(|(_, path)| path == root_path)
            .unwrap_or_else(|| panic!("no trace for {root_path}: {traces:?}"));
        let explained = run_fixture_copy(&root, &["--explain", id]);
        assert!(explained.status.success(), "{}", explained.stderr);
        assert!(
            !explained.stderr.contains("Checking"),
            "{}",
            explained.stderr
        );
        assert_eq!(trace_ids(&explained.stderr), std::slice::from_ref(id));
        assert!(
            explained.stderr.contains("execution path 1/"),
            "{}",
            explained.stderr
        );
    }

    let (id, _) = traces
        .iter()
        .find(|(_, path)| path == "local_sites::direct_macro")
        .unwrap();
    let source = root.join("app/src/lib.rs");
    let edited = format!(
        "// shifts every source range\n{}",
        fs::read_to_string(&source).unwrap()
    );
    fs::write(&source, edited).unwrap();
    let stale = run_fixture_copy(&root, &["--explain", id]);
    assert!(!stale.status.success());
    assert!(
        stale.stderr.contains(&format!(
            "note: the recorded analysis of trace ID `{id}` is stale"
        )),
        "{}",
        stale.stderr
    );
    assert!(stale.stderr.contains("Checking"), "{}", stale.stderr);
    assert!(
        stale.stderr.contains(&format!(
            "error: trace ID `{id}` was not found in this analysis"
        )),
        "{}",
        stale.stderr
    );
}

/// A normal run saves the paths behind its traces, and a bin unit's own
/// facts, so explaining a trace neither traces nor extracts again. Without
/// the saved paths, the replay analyzes the unit to list them.
#[test]
fn explain_lists_the_paths_a_previous_run_saved() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("binary");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/binary_report_roots"),
        &root,
    )
    .unwrap();
    let _guard = lock_nested_cargo();
    let report = run_fixture_copy(&root, &["-e", "panic"]);
    assert!(report.status.success(), "{}", report.stderr);
    let ids = trace_ids(&report.stderr);
    assert!(!ids.is_empty(), "{}", report.stderr);
    let index = root.join("target/sniff-test/explain-index");
    let records = fs::read_dir(&index)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.file_name().unwrap() != "replay")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1, "{records:?}");
    assert!(records[0].join("facts.json").is_file());
    assert!(records[0].join("panic.json").is_file());

    let explain = |root: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-sniff-test"));
        clean_cargo_package_env(&mut command);
        CommandOutput::from_output(
            command
                .current_dir(root)
                .env("SNIFF_PROPAGATION_STATS", "1")
                .args(["-e", "panic", "--explain", &ids[0], "--color", "never"])
                .output()
                .unwrap(),
        )
    };
    let saved = explain(&root);
    assert!(saved.status.success(), "{}", saved.stderr);
    assert_eq!(trace_ids(&saved.stderr), [ids[0].clone()]);
    assert!(
        saved.stderr.contains("execution path 1/1, step 1/"),
        "{}",
        saved.stderr
    );
    assert!(
        !saved.stderr.contains("sniff-propagation"),
        "{}",
        saved.stderr
    );

    fs::remove_dir_all(&records[0]).unwrap();
    let analyzed = explain(&root);
    assert!(analyzed.status.success(), "{}", analyzed.stderr);
    assert!(
        analyzed.stderr.contains("sniff-propagation"),
        "{}",
        analyzed.stderr
    );
    let notes = |stderr: &str| {
        stderr
            .lines()
            .filter(|line| !line.starts_with("sniff-propagation"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(notes(&saved.stderr), notes(&analyzed.stderr));
}

#[test]
fn converging_obligation_expands_each_diamond_edge_once() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("diamond");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/obligation_diamond"),
        &root,
    )
    .unwrap();
    let _guard = lock_nested_cargo();
    let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    clean_cargo_package_env(&mut command);
    let output = CommandOutput::from_output(
        command
            .current_dir(root)
            .env("SNIFF_PROPAGATION_STATS", "1")
            .args(["-e", "panic", "--message-format", "json"])
            .output()
            .unwrap(),
    );
    assert!(output.status.success(), "{}", output.stderr);
    let report: serde_json::Value = serde_json::from_str(output.stdout.trim()).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let stats = output
        .stderr
        .lines()
        .find_map(|line| line.strip_prefix("sniff-propagation "))
        .unwrap();
    let counts: Vec<usize> = stats
        .split_whitespace()
        .skip(1)
        .map(|n| n.parse().unwrap())
        .collect();
    // Six calls connect six functions. Both paths through join have the same
    // remaining obligation and the root call will replace either incoming anchor.
    assert_eq!(counts.len(), 4);
    assert!(
        counts[0] <= 6 && counts[1] <= 6,
        "diamond expanded redundant states: {stats}"
    );
}

#[test]
fn config_found_from_subdirectory() {
    let repo = repo_root();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let case = Case::new().working_dir("src");
    let (output, _, _temp) = run_case(
        &repo,
        &binary,
        "config_found_from_subdirectory",
        "panic_axioms",
        &case,
    );

    assert_eq!(
        output.status.code(),
        Some(101),
        "stderr:\n{}",
        output.stderr
    );
    assert!(
        !output.stderr.contains("no sniff-test.toml found"),
        "the manifest should be discovered from the fixture root:\n{}",
        output.stderr
    );
}

#[test]
fn rustflags_env_does_not_disable_analysis() {
    let repo = repo_root();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let case = Case::new().rustflags("--cfg sniff_test_cli_user_flag");
    let (output, _, _temp) = run_case(
        &repo,
        &binary,
        "rustflags_env_does_not_disable_analysis",
        "panic_axioms",
        &case,
    );

    assert_eq!(
        output.status.code(),
        Some(101),
        "stderr:\n{}",
        output.stderr
    );
}

#[test]
fn every_cargo_run_emits_the_workspace_report() {
    let name = "every_cargo_run_emits_the_workspace_report";
    let fixture = repo_root().join("tests/fixtures/panic_requirements");
    let temp = tempfile::Builder::new()
        .prefix("sniff-test-cli-repeat-report-")
        .tempdir()
        .expect("create temporary fixture directory");
    let root = temp.path().join("panic_requirements");
    copy_fixture_dir(&fixture, &root).expect("copy panic requirements fixture");

    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let case = Case::new().args(&["--message-format", "json"]);
    let run = || run_cargo_sniff_test(&binary, &root, name, &case);
    let _cargo_guard = lock_nested_cargo();
    let first = run();
    let second = run();

    for (run_name, output) in [("first", first), ("second", second)] {
        assert!(
            output.status.success(),
            "{run_name} run failed\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
        let report_count = output
            .stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|message| message["reason"] == "sniff-test-artifact")
            .count();
        assert_eq!(
            report_count, 1,
            "{run_name} run should emit exactly one workspace report\nstdout:\n{}",
            output.stdout
        );
    }
}

#[test]
fn only_selected_packages_supply_report_roots() {
    let temp = tempfile::tempdir().expect("create test workspace");
    let root = temp.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir_all(root.join("dep/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"
[package]
name = "app"
version = "0.1.0"
edition = "2024"
[workspace]
members = ["dep"]
[dependencies]
dep = { path = "dep" }
"#,
    )
    .unwrap();
    fs::write(
        root.join("dep/Cargo.toml"),
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        root.join("dep/src/lib.rs"),
        "pub fn greeting() {}\npub fn boom() { panic!(\"boom\"); }\n",
    )
    .unwrap();
    let main = root.join("src/main.rs");
    fs::write(&main, "fn main() { dep::greeting(); }\n").unwrap();
    let config = root.join("sniff-test.toml");
    fs::write(&config, "[analysis]\nreport-roots = \"public\"\n").unwrap();

    let _cargo_guard = lock_nested_cargo();
    let run = |selection: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-sniff-test"));
        clean_cargo_package_env(&mut command);
        let output = command
            .env("CARGO_PRIMARY_PACKAGE", "1")
            .current_dir(root)
            .args(["-e", "panic", "--message-format", "json", "--"])
            .args(selection)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|report| report["reason"] == "sniff-test-artifact")
            .map(|report| {
                (
                    report["artifact"]["crate-name"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    report["findings"].clone(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let app_only = run(&[]);
    assert_eq!(app_only.len(), 1);
    assert_eq!(app_only["app"], serde_json::json!([]));
    let dep_only = run(&["-p", "dep"]);
    assert_eq!(dep_only.len(), 1);
    assert_eq!(dep_only["dep"][0]["root"], "dep::boom");
    assert_eq!(run(&["-p", "app"]), app_only);
    let workspace = run(&["--workspace"]);
    assert_eq!(workspace.len(), 2);
    assert_eq!(workspace["dep"], dep_only["dep"]);
    assert_eq!(workspace["app"], app_only["app"]);

    fs::write(config, "[analysis]\nreport-roots = [\"app::main\"]\n").unwrap();
    assert_eq!(run(&[]), app_only);
    fs::write(main, "fn main() { dep::boom(); }\n").unwrap();
    let reachable = run(&[]);
    assert_eq!(reachable.len(), 1);
    let finding = &reachable["app"][0];
    assert_eq!(finding["root"], "app::main");
    assert!(finding.to_string().contains("dep::boom"), "{finding}");
}

#[test]
fn cargo_frontend_skips_build_scripts() {
    check_build_script_scope("build.rs", false);
}

#[test]
fn cargo_frontend_skips_custom_build_scripts() {
    check_build_script_scope("builder/main.rs", false);
}

#[test]
fn cargo_frontend_skips_dependency_build_scripts() {
    check_build_script_scope("build.rs", true);
}

#[test]
fn cargo_frontend_skips_custom_dependency_build_scripts() {
    check_build_script_scope("builder/main.rs", true);
}

fn check_build_script_scope(script_path: &str, dependency: bool) {
    let temp = tempfile::tempdir().expect("temp dir");
    fs::create_dir(temp.path().join("src")).expect("create source directory");
    let mut manifest = format!(
        "[package]\nname = \"build-script-scope\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = {script_path:?}\n\n[workspace]\nexclude = [\"dependency\"]\n\n[[bin]]\nname = \"build_script_example\"\npath = \"src/main.rs\"\n"
    );
    if dependency {
        manifest
            .push_str("\n[dependencies]\nbuild-helper-dependency = { path = \"dependency\" }\n");
        let dep = temp.path().join("dependency");
        fs::create_dir_all(dep.join("src")).expect("create dependency source directory");
        fs::write(
            dep.join("Cargo.toml"),
            format!("[package]\nname = \"build-helper-dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\nbuild = {script_path:?}\n"),
        )
        .expect("write dependency manifest");
        write_scope_build_script(&dep, script_path);
        fs::write(
            dep.join("src/lib.rs"),
            "const _: &str = env!(\"BUILD_SCRIPT_RAN\");\npub fn dependency_api() {}\n",
        )
        .expect("write dependency source");
    }
    fs::write(temp.path().join("Cargo.toml"), manifest).expect("write Cargo manifest");
    write_scope_build_script(temp.path(), script_path);
    let library = if dependency {
        "const _: &str = env!(\"BUILD_SCRIPT_RAN\");\npub fn library_target() { build_helper_dependency::dependency_api(); }\n"
    } else {
        "const _: &str = env!(\"BUILD_SCRIPT_RAN\");\npub fn library_target() {}\n"
    };
    fs::write(temp.path().join("src/lib.rs"), library).expect("write library source");
    fs::write(temp.path().join("src/main.rs"), "fn main() {}\n")
        .expect("write ordinary binary with a build_script_ name");

    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let cache_dir = temp.path().join("cache");
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let _cargo_guard = lock_nested_cargo();
    let output = command
        .args(["--message-format", "json", "--color", "never"])
        .arg("--cache-dir")
        .arg(&cache_dir)
        .current_dir(temp.path())
        .output()
        .expect("run cargo frontend");

    assert!(
        output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let crate_names = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|report| report["reason"] == "sniff-test-artifact")
        .filter_map(|report| report["artifact"]["crate-name"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    assert_eq!(crate_names.len(), 2, "reports: {crate_names:?}");
    assert!(crate_names.iter().any(|name| name == "build_script_scope"));
    assert!(
        crate_names
            .iter()
            .any(|name| name == "build_script_example")
    );
    if dependency {
        let cache_path = artifact_cache_for_crate(&cache_dir, "build_helper_dependency");
        let cache: serde_json::Value =
            serde_json::from_slice(&fs::read(cache_path).expect("read dependency cache"))
                .expect("parse dependency cache");
        assert_eq!(cache["artifact"]["scope"], "dependency");
    }
}

fn write_scope_build_script(root: &Path, script_path: &str) {
    let path = root.join(script_path);
    fs::create_dir_all(path.parent().expect("script directory")).expect("create script directory");
    fs::write(
        path,
        "pub fn unused_panic() { panic!(\"build helper\"); }\nfn main() { println!(\"cargo::rustc-env=BUILD_SCRIPT_RAN=yes\"); }\n",
    )
    .expect("write build script");
}

#[test]
fn cargo_frontend_ignores_compile_time_proc_macro_artifacts() {
    let temp = tempfile::tempdir().expect("temp dir");
    let app = temp.path().join("app");
    let macros = temp.path().join("macros");
    let empty_macros = temp.path().join("empty-macros");
    fs::create_dir_all(app.join("src")).expect("create app source directory");
    fs::create_dir_all(macros.join("src")).expect("create proc-macro source directory");
    fs::create_dir_all(empty_macros.join("src")).expect("create empty proc-macro source directory");
    fs::write(
        temp.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"app\", \"macros\", \"empty-macros\"]\nresolver = \"2\"\n",
    )
    .expect("write workspace manifest");
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname = \"proc-macro-consumer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nempty-macros = { path = \"../empty-macros\" }\nworkspace-macros = { path = \"../macros\" }\n",
    )
    .expect("write app manifest");
    fs::write(
        app.join("src/lib.rs"),
        "extern crate empty_macros;\nuse workspace_macros::passthrough;\n\n#[passthrough]\npub fn public_api() {}\n",
    )
    .expect("write app source");
    fs::write(
        macros.join("Cargo.toml"),
        "[package]\nname = \"workspace-macros\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\nproc-macro = true\n",
    )
    .expect("write proc-macro manifest");
    fs::write(
        macros.join("src/lib.rs"),
        "use proc_macro::TokenStream;\n\n#[proc_macro_attribute]\npub fn passthrough(_: TokenStream, item: TokenStream) -> TokenStream { item }\n",
    )
    .expect("write proc-macro source");
    fs::write(
        empty_macros.join("Cargo.toml"),
        "[package]\nname = \"empty-macros\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\nproc-macro = true\n",
    )
    .expect("write empty proc-macro manifest");
    fs::write(empty_macros.join("src/lib.rs"), "").expect("write empty proc-macro source");

    let cache_dir = temp.path().join("cache");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let _cargo_guard = lock_nested_cargo();
    let output = command
        .args(["--cache-dir"])
        .arg(cache_dir)
        .args(["--color", "never", "--", "-p", "proc-macro-consumer"])
        .current_dir(temp.path())
        .output()
        .expect("run the proc-macro consumer");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr:\n{stderr}");
    assert!(
        !stderr.contains("failed to load required dependency artifact facts"),
        "proc macros are compile-time tools, not runtime graph dependencies:\n{stderr}"
    );
}

/// A compile error through the driver must exit with rustc's ordinary status,
/// not a 101 panic exit.
#[test]
fn direct_driver_compile_error_follows_rustc_exit_status() {
    let temp = tempfile::Builder::new()
        .prefix("sniff-test-cli-compile-error-")
        .tempdir()
        .expect("temp dir");
    let source = temp.path().join("broken.rs");
    fs::write(&source, "pub fn broken() -> u32 { \"text\" }\n").expect("write source");

    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let mut command = Command::new(&driver);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "broken",
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(&source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .current_dir(temp.path())
        .output()
        .expect("run driver");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(
        output.status.code(),
        Some(1),
        "driver exited {:?}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(stderr.contains("E0308"), "stderr:\n{stderr}");
    assert!(
        !stderr.contains("internal compiler error"),
        "stderr:\n{stderr}"
    );
}

#[test]
fn standalone_direct_driver_emits_a_workspace_report_with_linked_rustc_version() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = repo_root().join("tests/fixtures/direct_panic/src/lib.rs");
    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let mut command = Command::new(driver);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "version_probe",
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .env("RUSTC", "/definitely/missing/rustc")
        .current_dir(temp.path())
        .output()
        .expect("run driver");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse artifact report");
    let rustc_version = report["rustc-version"]
        .as_str()
        .expect("rustc version should be a string");
    assert_ne!(rustc_version, "rustc unknown");
    assert!(
        rustc_version.starts_with("rustc "),
        "unexpected rustc version: {rustc_version}"
    );
}

#[test]
fn direct_dependency_unit_silently_caches_complete_policy_neutral_facts() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = temp.path().join("dependency.rs");
    fs::write(
        &source,
        r#"#![allow(dead_code)]

pub fn exported() {}

fn unreachable_private_helper(values: &[u8], index: usize) -> u8 {
    values[index]
}

pub struct Probe;

impl Probe {
    pub fn associated() {}

    fn unreachable_private_associated_helper() {
        panic!("unreachable private associated helper");
    }
}
"#,
    )
    .expect("write dependency source");
    let cache_dir = temp.path().join("cache");
    let output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "artifact_facts_dependency",
        &source,
        None,
        "json",
        &["-Zno-codegen"],
    );
    assert_silent_success(&output, "dependency unit");

    let cache_path = artifact_cache_for_crate(&cache_dir, "artifact_facts_dependency");
    let serialized = fs::read_to_string(&cache_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", cache_path.display()));
    let cache: serde_json::Value =
        serde_json::from_str(&serialized).expect("cache should contain JSON");
    assert_eq!(cache["format-version"], CACHE_FORMAT_VERSION);
    assert_eq!(cache["artifact"]["crate-name"], "artifact_facts_dependency");
    assert_eq!(cache["artifact"]["scope"], "dependency");
    assert!(cache["artifact"]["id"]["stable-crate-id"].is_u64());
    assert_eq!(
        cache["artifact"]["id"]["svh"].as_str().map(str::len),
        Some(32)
    );

    let functions = cache["facts"]["functions"]
        .as_array()
        .expect("function facts should be an array");
    let display_paths = functions
        .iter()
        .map(|function| {
            function["display-path"]
                .as_str()
                .expect("function display path should be a string")
        })
        .collect::<Vec<_>>();
    for expected_name in [
        "exported",
        "unreachable_private_helper",
        "associated",
        "unreachable_private_associated_helper",
    ] {
        assert!(
            display_paths
                .iter()
                .any(|path| path.rsplit("::").next() == Some(expected_name)),
            "permanent facts omitted {expected_name}; cached paths: {display_paths:#?}"
        );
    }
    assert!(
        functions.iter().any(|function| {
            function["display-path"]
                .as_str()
                .is_some_and(|path| path.ends_with("::unreachable_private_helper"))
        }),
        "permanent facts omitted the private helper"
    );
    assert!(cache["facts"].get("tables").is_none());
    assert!(functions.iter().any(|function| {
        function["effects"].as_array().is_some_and(|effects| {
            effects.iter().any(|effect| {
                effect["effect"] == "panic"
                    && effect["kind"].as_str().is_some_and(|kind| !kind.is_empty())
            })
        })
    }));

    assert_json_keys_absent(
        &cache["facts"],
        &[
            "compiler-fingerprint",
            "finding",
            "findings",
            "scope",
            "trace",
            "traces",
            "policy",
            "policies",
        ],
    );
}

fn assert_definition_backed_display_paths(value: &serde_json::Value, forbidden: &str) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, value) in fields {
                if name == "display-path" {
                    let path = value
                        .as_str()
                        .expect("display paths in artifact facts must be strings");
                    assert!(
                        !path.contains(forbidden),
                        "consumer-visible re-export leaked into display path `{path}`"
                    );
                }
                assert_definition_backed_display_paths(value, forbidden);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                assert_definition_backed_display_paths(value, forbidden);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn assert_consumer_definition_paths(consumer_facts: &str, consumer_document: &serde_json::Value) {
    for expected in [
        r#""display-path":"core::slice::<impl [T]>::get_unchecked""#,
        r#""display-path":"core::ub_checks::assert_unsafe_precondition""#,
        r#""display-path":"core::panicking::panic_nounwind_fmt""#,
    ] {
        assert!(
            consumer_facts.contains(expected),
            "consumer facts omitted definition-backed path {expected}:\n{consumer_facts}"
        );
    }
    assert!(
        !consumer_facts.contains(
            "core::definition_path_reexport::macros::internal::core::panicking::panic_nounwind_fmt"
        ),
        "session-visible re-export aliases must not remain in the definition-backed facts"
    );
    assert_definition_backed_display_paths(
        consumer_document,
        "definition_path_reexport::macros::internal::core",
    );
}

#[test]
fn cached_definition_paths_ignore_dependency_reexports() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = temp.path().join("definition_path_reexport.rs");
    fs::write(
        &source,
        r"#![allow(dead_code)]

pub mod macros {
    pub mod internal {
        pub use core;
    }
}

pub fn exported(values: &[u8], index: usize) -> u8 {
    // SAFETY: this fixture intentionally models an audited caller.
    unsafe { *values.get_unchecked(index) }
}
",
    )
    .expect("write dependency source");
    let cache_dir = temp.path().join("cache");
    let dependency_rlib = temp.path().join("libdefinition_path_reexport.rlib");
    let output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "definition_path_reexport",
        &source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_silent_success(&output, "dependency unit");

    let cache_path = artifact_cache_for_crate(&cache_dir, "definition_path_reexport");
    let serialized = fs::read_to_string(&cache_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", cache_path.display()));
    let defining_facts: serde_json::Value =
        serde_json::from_str(&serialized).expect("dependency cache should be JSON");
    assert_eq!(defining_facts["artifact"]["scope"], "dependency");

    assert!(
        serialized.contains("assert_unsafe_precondition"),
        "the fixture must exercise the core unsafe-precondition macro:\n{serialized}"
    );
    assert_definition_backed_display_paths(
        &defining_facts,
        "definition_path_reexport::macros::internal::core",
    );

    let workspace_source = temp.path().join("definition_path_consumer.rs");
    fs::write(
        &workspace_source,
        "pub fn exported(values: &[u8], index: usize) -> u8 {\n\
         definition_path_reexport::exported(values, index)\n\
         }\n",
    )
    .expect("write workspace source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\n\
         report-roots = [\"definition_path_consumer::exported\"]\n\
         \n\
         [panic.lints]\n\
         operation = \"allow\"\n\
         invocation = \"deny\"\n",
    )
    .expect("write manifest");
    let workspace = run_workspace_unit(
        temp.path(),
        &cache_dir,
        &manifest,
        "definition_path_consumer",
        &workspace_source,
        "json",
        |command| {
            command.arg("--extern").arg(format!(
                "definition_path_reexport={}",
                dependency_rlib.display()
            ));
        },
    );
    assert_success(&workspace, "workspace consumer");
    assert!(
        !String::from_utf8_lossy(&workspace.stdout).contains("panic-invocation"),
        "the default unsafe-precondition macro boundary must suppress its panic sink:\n{}",
        String::from_utf8_lossy(&workspace.stdout)
    );
    let consumer_cache = artifact_cache_for_crate(&cache_dir, "definition_path_consumer");
    let consumer_facts = fs::read_to_string(&consumer_cache).unwrap_or_else(|error| {
        panic!(
            "failed to read consumer cache {}: {error}",
            consumer_cache.display()
        )
    });
    let consumer_document: serde_json::Value =
        serde_json::from_str(&consumer_facts).expect("consumer cache should be JSON");
    assert_eq!(consumer_document["artifact"]["scope"], "workspace");

    assert!(
        consumer_facts.contains("assert_unsafe_precondition"),
        "the consumer fixture must extract the core unsafe-precondition macro:\n{consumer_facts}"
    );
    assert_consumer_definition_paths(&consumer_facts, &consumer_document);
}

#[test]
fn workspace_lint_policy_reinterprets_unchanged_dependency_facts() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture = PolicyReinterpretationFixture::new(temp.path());
    let dependency_output = run_dependency_unit(
        temp.path(),
        &fixture.cache_dir,
        "policy_dependency",
        &fixture.dependency_source,
        Some(&fixture.dependency_rlib),
        "json",
        &["-Coverflow-checks=off"],
    );
    assert_silent_success(&dependency_output, "dependency unit");

    let dependency_cache = artifact_cache_for_crate(&fixture.cache_dir, "policy_dependency");
    let initial_bytes = fs::read(&dependency_cache)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", dependency_cache.display()));
    let initial_document: serde_json::Value =
        serde_json::from_slice(&initial_bytes).expect("dependency cache should contain JSON");
    assert_eq!(initial_document["format-version"], CACHE_FORMAT_VERSION);
    assert_eq!(initial_document["artifact"]["scope"], "dependency");
    assert!(initial_document["facts"].get("tables").is_none());
    assert!(initial_document.get("analysis-id").is_none());
    let cache_modified_before = fs::metadata(&dependency_cache)
        .and_then(|metadata| metadata.modified())
        .expect("read dependency cache modification time");
    let rlib_modified_before = fs::metadata(&fixture.dependency_rlib)
        .and_then(|metadata| metadata.modified())
        .expect("read dependency artifact modification time");

    let run_workspace = |manifest: &Path| {
        run_workspace_unit(
            temp.path(),
            &fixture.cache_dir,
            manifest,
            "policy_workspace",
            &fixture.workspace_source,
            "json",
            |command| {
                command
                    .arg("--extern")
                    .arg(format!(
                        "policy_dependency={}",
                        fixture.dependency_rlib.display()
                    ))
                    // A workspace and dependency may legitimately use distinct Cargo
                    // package-profile compiler settings. Cache validity is bound to
                    // the dependency's loaded rustc identity, not this root's flags.
                    .arg("-Coverflow-checks=on");
            },
        )
    };

    let allowed = run_workspace(&fixture.allow_manifest);
    assert_success(&allowed, "allow-policy workspace unit");
    let allowed_report: serde_json::Value =
        serde_json::from_slice(&allowed.stdout).expect("parse allowed workspace report");
    assert_eq!(allowed_report["reason"], "sniff-test-artifact");
    assert_eq!(
        allowed_report["findings"],
        serde_json::json!([]),
        "allow policy should filter the dependency compiler assertion"
    );

    let denied = run_workspace(&fixture.deny_manifest);
    assert_success(&denied, "deny-policy workspace unit");
    let denied_report: serde_json::Value =
        serde_json::from_slice(&denied.stdout).expect("parse denied workspace report");
    assert_denied_dependency_bounds_check(&denied_report);

    let final_bytes = fs::read(&dependency_cache)
        .unwrap_or_else(|error| panic!("failed to reread {}: {error}", dependency_cache.display()));
    assert_eq!(
        final_bytes, initial_bytes,
        "lint-only workspace runs must not rewrite dependency facts"
    );
    assert_eq!(
        fs::metadata(&dependency_cache)
            .and_then(|metadata| metadata.modified())
            .expect("reread dependency cache modification time"),
        cache_modified_before,
        "lint-only workspace runs rewrote the dependency cache"
    );
    assert_eq!(
        fs::metadata(&fixture.dependency_rlib)
            .and_then(|metadata| metadata.modified())
            .expect("reread dependency artifact modification time"),
        rlib_modified_before,
        "workspace reinterpretation recompiled the dependency artifact"
    );
}

#[test]
fn dependency_compiler_settings_select_distinct_rustc_artifact_ids() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = temp.path().join("compiler_identity.rs");
    fs::write(
        &source,
        "pub fn indexed(values: &[u8], index: usize) -> u8 { values[index] }\n",
    )
    .expect("write dependency source");
    let cache_dir = temp.path().join("cache");

    for setting in ["off", "on"] {
        let artifact = temp
            .path()
            .join(format!("libcompiler_identity_{setting}.rlib"));
        let output = run_dependency_unit(
            temp.path(),
            &cache_dir,
            "compiler_identity",
            &source,
            Some(&artifact),
            "json",
            &[if setting == "on" {
                "-Coverflow-checks=on"
            } else {
                "-Coverflow-checks=off"
            }],
        );
        assert_silent_success(&output, "dependency compiler-setting variant");
    }

    let caches = artifact_caches_for_crate(&cache_dir, "compiler_identity");
    assert_eq!(
        caches.len(),
        2,
        "compiler settings that affect extracted MIR must select distinct rustc artifact IDs"
    );
    let identities = caches
        .iter()
        .map(|path| {
            let cache: serde_json::Value =
                serde_json::from_slice(&fs::read(path).expect("read artifact cache"))
                    .expect("artifact cache should contain JSON");
            cache["artifact"]["id"].clone()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        identities[0]["stable-crate-id"], identities[1]["stable-crate-id"],
        "the crate identity should remain stable"
    );
    assert_ne!(
        identities[0]["svh"], identities[1]["svh"],
        "rustc's SVH should distinguish compiler behavior"
    );
}

#[test]
fn cargo_output_suffix_does_not_change_rustc_artifact_identity() {
    let temp = tempfile::tempdir().expect("temp dir");
    let source = temp.path().join("output_shape_identity.rs");
    fs::write(&source, "pub fn dependency_body() {}\n").expect("write dependency source");
    let cache_dir = temp.path().join("cache");

    let rlib = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "output_shape_identity",
        &source,
        None,
        "json",
        &["-Cextra-filename=-rlib"],
    );
    assert_silent_success(&rlib, "rlib dependency unit");
    let first_path = artifact_cache_for_crate(&cache_dir, "output_shape_identity");
    let first_cache: serde_json::Value =
        serde_json::from_slice(&fs::read(&first_path).expect("read rlib cache"))
            .expect("rlib cache should contain JSON");

    let renamed_rlib = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "output_shape_identity",
        &source,
        None,
        "json",
        &["-Cextra-filename=-second"],
    );
    assert_silent_success(&renamed_rlib, "renamed rlib dependency unit");
    let caches = artifact_caches_for_crate(&cache_dir, "output_shape_identity");
    assert_eq!(
        caches,
        [first_path],
        "Cargo output suffixes must not create cache identities"
    );
    let second_cache: serde_json::Value =
        serde_json::from_slice(&fs::read(&caches[0]).expect("read renamed rlib cache"))
            .expect("renamed rlib cache should contain JSON");
    assert_eq!(
        first_cache["artifact"]["id"], second_cache["artifact"]["id"],
        "rustc should identify both output names as the same artifact"
    );
}

#[test]
fn ordinary_workspace_binary_is_interpreted_without_a_cache_identity() {
    let temp = tempfile::tempdir().expect("temp dir");
    let cache_dir = temp.path().join("cache");
    let dependency_source = temp.path().join("workspace_binary_dependency.rs");
    fs::write(&dependency_source, "pub fn touch() {}\n").expect("write dependency source");
    let dependency_rlib = temp.path().join("libworkspace_binary_dependency.rlib");
    let dependency = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "workspace_binary_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_silent_success(&dependency, "workspace binary dependency");

    let source = temp.path().join("workspace_binary.rs");
    fs::write(
        &source,
        "fn main() {\n    let unused = 1_u8;\n    workspace_binary_dependency::touch();\n}\n",
    )
    .expect("write workspace binary");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\nreport-roots = [\"workspace_binary::main\"]\n",
    )
    .expect("write manifest");
    let mut command = direct_driver_command();
    let output = command
        .args(["--manifest"])
        .arg(&manifest)
        .args(["--cache-dir"])
        .arg(&cache_dir)
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "workspace_binary",
            "--crate-type",
            "bin",
            "--edition",
            "2024",
        ])
        .arg(&source)
        .arg("--extern")
        .arg(format!(
            "workspace_binary_dependency={}",
            dependency_rlib.display()
        ))
        .args([
            "--sysroot",
            rustc_sysroot().as_str(),
            "--emit=dep-info,metadata",
            "-C",
            "opt-level=3",
            "-C",
            "embed-bitcode=no",
            "-C",
            "metadata=1edabe6620e8238b",
            "-C",
            "extra-filename=-45e50dbbc42c973f",
            "-C",
            "strip=debuginfo",
            "-Z",
            "always-encode-mir",
            "-Z",
            "mir-opt-level=2",
            "-Z",
            "inline-mir=no",
            "-Z",
            "inline-mir-threshold=0",
            "-Z",
            "inline-mir-forwarder-threshold=0",
            "-Z",
            "inline-mir-hint-threshold=0",
            "-Z",
            "mir-enable-passes=-Inline,-ForceInline",
        ])
        .arg("-L")
        .arg(format!("dependency={}", temp.path().display()))
        .env("CARGO_PRIMARY_PACKAGE", "1")
        .current_dir(temp.path())
        .output()
        .expect("run workspace binary");

    assert_success(&output, "workspace binary");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse workspace binary report");
    assert_eq!(report["artifact"]["crate-name"], "workspace_binary");
    assert!(
        artifact_caches_for_crate(&cache_dir, "workspace_binary").is_empty(),
        "ordinary binaries must not receive a synthetic persisted identity"
    );
    assert_eq!(
        artifact_caches_for_crate(&cache_dir, "workspace_binary_dependency").len(),
        1,
        "the dependency should retain its real rustc cache identity"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the regression proves the cache identity, extracted marker delta, and workspace rejection together"
)]
fn stale_source_marker_facts_are_rejected_even_when_rustc_identity_is_unchanged() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dependency_source = temp.path().join("stale_marker_dependency.rs");
    fs::write(
        &dependency_source,
        "pub fn read(pointer: *const u8) -> u8 {\n\
             // SAFETY: the caller guarantees that the byte is readable.\n\
             unsafe { *pointer }\n\
         }\n",
    )
    .expect("write marked dependency source");
    let dependency_rlib = temp.path().join("libstale_marker_dependency.rlib");
    let stale_cache_dir = temp.path().join("stale-cache");
    let marked = run_dependency_unit(
        temp.path(),
        &stale_cache_dir,
        "stale_marker_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_silent_success(&marked, "marked dependency unit");
    let stale_cache = artifact_cache_for_crate(&stale_cache_dir, "stale_marker_dependency");
    let stale_document: serde_json::Value =
        serde_json::from_slice(&fs::read(&stale_cache).expect("read stale cache"))
            .expect("stale cache should contain JSON");
    assert!(
        artifact_marker_count(&stale_document) > 0,
        "the regression requires a cached source marker"
    );

    fs::write(
        &dependency_source,
        "pub fn read(pointer: *const u8) -> u8 {\n\
             // XAFETY: the caller guarantees that the byte is readable.\n\
             unsafe { *pointer }\n\
         }\n",
    )
    .expect("replace only the marker prefix with same-length text");
    let fresh_cache_dir = temp.path().join("fresh-cache");
    let unmarked = run_dependency_unit(
        temp.path(),
        &fresh_cache_dir,
        "stale_marker_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_silent_success(&unmarked, "unmarked dependency unit");
    let fresh_cache = artifact_cache_for_crate(&fresh_cache_dir, "stale_marker_dependency");
    let fresh_document: serde_json::Value =
        serde_json::from_slice(&fs::read(&fresh_cache).expect("read fresh cache"))
            .expect("fresh cache should contain JSON");
    assert_eq!(
        artifact_marker_count(&fresh_document),
        0,
        "the replacement source must remove the cached marker semantics"
    );
    assert_eq!(
        stale_document["artifact"]["id"], fresh_document["artifact"]["id"],
        "ordinary marker comments are intentionally outside rustc's artifact identity"
    );

    let workspace_source = temp.path().join("stale_marker_workspace.rs");
    fs::write(
        &workspace_source,
        "pub fn workspace_root(pointer: *const u8) -> u8 {\n\
             stale_marker_dependency::read(pointer)\n\
         }\n",
    )
    .expect("write workspace source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\n\
         report-roots = [\"stale_marker_workspace::workspace_root\"]\n\
         \n\
         [safety.lints]\n\
         operation = \"deny\"\n",
    )
    .expect("write manifest");
    let output = run_workspace_unit(
        temp.path(),
        &stale_cache_dir,
        &manifest,
        "stale_marker_workspace",
        &workspace_source,
        "human",
        |command| {
            command.arg("--extern").arg(format!(
                "stale_marker_dependency={}",
                dependency_rlib.display()
            ));
        },
    );

    assert!(!output.status.success(), "stale marker facts was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cached source marker facts"),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("content hash"),
        "source mismatch should explain the failed integrity check:\n{stderr}"
    );
}

#[test]
fn fixed_name_dependency_cache_must_match_the_crate_rustc_actually_loaded() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dependency_source = temp.path().join("fixed_identity_dependency.rs");
    fs::write(
        &dependency_source,
        "pub fn dependency_value() -> u8 { 1 }\n",
    )
    .expect("write initial dependency source");
    // The output filename is intentionally unrelated to the crate metadata;
    // cache lookup must not infer artifact identity from this stem.
    let dependency_rlib = temp.path().join("libcustom-output-name.rlib");
    let cache_dir = temp.path().join("cache");
    let sysroot = rustc_sysroot();

    let analyzed_output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "fixed_identity_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "human",
        &[],
    );
    assert_success(&analyzed_output, "analyzed dependency");

    // Replace the exact same output filename without running sniff-test, so
    // The current cache deliberately contains only the previous rustc identity.
    fs::write(
        &dependency_source,
        "pub fn dependency_value() -> u8 { 2 }\n",
    )
    .expect("replace dependency source");
    let rustc = std::env::var_os("RUSTC").map_or_else(|| PathBuf::from("rustc"), PathBuf::from);
    let replacement = Command::new(rustc)
        .args([
            "--crate-name",
            "fixed_identity_dependency",
            "--crate-type",
            "rlib",
            "--edition",
            "2024",
        ])
        .arg(&dependency_source)
        .arg("-o")
        .arg(&dependency_rlib)
        .args(["--sysroot", sysroot.as_str()])
        .current_dir(temp.path())
        .output()
        .expect("compile replacement dependency");
    assert!(
        replacement.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&replacement.stdout),
        String::from_utf8_lossy(&replacement.stderr)
    );

    let workspace_source = temp.path().join("fixed_identity_workspace.rs");
    fs::write(
        &workspace_source,
        "pub fn workspace_root() -> u8 { renamed_dependency::dependency_value() }\n",
    )
    .expect("write workspace source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\nreport-roots = [\"fixed_identity_workspace::workspace_root\"]\n",
    )
    .expect("write manifest");
    let output = run_workspace_unit(
        temp.path(),
        &cache_dir,
        &manifest,
        "fixed_identity_workspace",
        &workspace_source,
        "human",
        |command| {
            command
                .arg("--extern")
                .arg(format!("renamed_dependency={}", dependency_rlib.display()));
        },
    );

    assert!(!output.status.success(), "stale cache was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("missing artifact facts for"),
        "stderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches("missing artifact facts for").count(),
        1,
        "the new rustc identity should be reported missing once\nstderr:\n{stderr}"
    );
}

#[test]
fn unused_dependency_facts_produce_no_workspace_findings() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dependency_source = temp.path().join("unused_ir_dependency.rs");
    fs::write(
        &dependency_source,
        "pub fn unreachable_dependency_panic() { panic!(\"unused\") }\n",
    )
    .expect("write dependency source");
    let dependency_rlib = temp.path().join("libunused_ir_dependency.rlib");
    let cache_dir = temp.path().join("cache");
    let dependency_output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "unused_ir_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_silent_success(&dependency_output, "unused dependency analysis");

    let workspace_source = temp.path().join("unused_ir_workspace.rs");
    fs::write(&workspace_source, "pub fn workspace_root() {}\n").expect("write workspace source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\nreport-roots = [\"unused_ir_workspace::workspace_root\"]\n",
    )
    .expect("write manifest");
    let output = run_workspace_unit(
        temp.path(),
        &cache_dir,
        &manifest,
        "unused_ir_workspace",
        &workspace_source,
        "json",
        |command| {
            command
                .arg("-L")
                .arg(temp.path())
                .arg("--extern")
                .arg("unused_ir_dependency");
        },
    );
    assert_success(&output, "unused dependency workspace analysis");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse workspace report");
    assert_eq!(report["findings"], serde_json::json!([]));
}

#[test]
fn cached_dependency_source_is_verified_before_rendering_a_snippet() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dependency_source = temp.path().join("cached_source_dependency.rs");
    fs::write(
        &dependency_source,
        "pub fn indexed(values: &[u8], index: usize) -> u8 {\n    values[index]\n}\n",
    )
    .expect("write dependency source");
    let dependency_rlib = temp.path().join("libcached_source_dependency.rlib");
    let workspace_source = temp.path().join("cached_source_workspace.rs");
    fs::write(
        &workspace_source,
        "pub fn workspace_root(values: &[u8], index: usize) -> u8 {\n\
             cached_source_dependency::indexed(values, index)\n\
         }\n",
    )
    .expect("write workspace source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(
        &manifest,
        "[analysis]\n\
         report-roots = [\"cached_source_workspace::workspace_root\"]\n\
         \n\
         [panic.lints]\n\
         operation = \"warn\"\n\
         invocation = \"allow\"\n",
    )
    .expect("write manifest");

    let cache_dir = temp.path().join("cache");
    let dependency_output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "cached_source_dependency",
        &dependency_source,
        Some(&dependency_rlib),
        "human",
        &[],
    );
    assert_silent_success(&dependency_output, "dependency analysis");

    let run_workspace = |suffix: &str| {
        run_workspace_unit(
            temp.path(),
            &cache_dir,
            &manifest,
            "cached_source_workspace",
            &workspace_source,
            "human",
            |command| {
                command
                    .arg("--extern")
                    .arg(format!(
                        "cached_source_dependency={}",
                        dependency_rlib.display()
                    ))
                    .arg("-C")
                    .arg(format!("extra-filename={suffix}"));
            },
        )
    };

    let available = run_workspace("-source-available");
    assert_success(&available, "workspace unit with available source");
    let available_stderr = String::from_utf8_lossy(&available.stderr);
    assert!(
        available_stderr.contains("values[index]"),
        "verified dependency source should render its snippet:\n{available_stderr}"
    );
    assert!(
        available_stderr.contains(&dependency_source.display().to_string()),
        "verified dependency source should render its location:\n{available_stderr}"
    );

    fs::write(
        &dependency_source,
        "pub fn indexed(_values: &[u8], _index: usize) -> u8 {\n    7\n}\n",
    )
    .expect("replace dependency source without recompiling it");
    let unavailable = run_workspace("-source-unavailable");
    assert_success(&unavailable, "workspace unit with unavailable source");
    let unavailable_stderr = String::from_utf8_lossy(&unavailable.stderr);
    assert!(
        unavailable_stderr.contains("the recorded source location was unavailable"),
        "source verification failure should be explicit:\n{unavailable_stderr}"
    );
    assert!(
        !unavailable_stderr.contains("values[index]"),
        "stale source text must not be rendered:\n{unavailable_stderr}"
    );
    let span_locations = unavailable_stderr
        .lines()
        .filter(|line| line.trim_start().starts_with("-->"))
        .collect::<Vec<_>>();
    let workspace_source_path = workspace_source.display().to_string();
    assert!(
        !span_locations.is_empty()
            && span_locations
                .iter()
                .all(|location| location.contains(&workspace_source_path)),
        "only verified workspace locations may be spanned when the cached effect source is unavailable:\n{unavailable_stderr}"
    );
}

#[test]
fn workspace_unit_fails_when_required_extern_artifact_facts_are_missing() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dependency_source = temp.path().join("required_ir_dep.rs");
    fs::write(&dependency_source, "pub fn dependency_body() {}\n")
        .expect("write dependency source");
    let dependency_rlib = temp.path().join("librequired_ir_dep.rlib");
    let cache_dir = temp.path().join("cache");
    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));

    let dependency_output = run_dependency_unit(
        temp.path(),
        &cache_dir,
        "required_ir_dep",
        &dependency_source,
        Some(&dependency_rlib),
        "json",
        &[],
    );
    assert_success(&dependency_output, "required dependency analysis");
    assert!(dependency_rlib.is_file(), "dependency rlib was not written");

    let dependency_cache = artifact_cache_for_crate(&cache_dir, "required_ir_dep");
    fs::remove_file(&dependency_cache)
        .unwrap_or_else(|error| panic!("failed to remove {}: {error}", dependency_cache.display()));

    let workspace_source = temp.path().join("workspace.rs");
    fs::write(
        &workspace_source,
        "pub fn workspace_root() { required_ir_dep::dependency_body(); }\n",
    )
    .expect("write workspace source");
    let mut workspace_command = Command::new(driver);
    clean_cargo_package_env(&mut workspace_command);
    let workspace_output = workspace_command
        .args(["--cache-dir"])
        .arg(&cache_dir)
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "missing_ir_workspace",
            "--crate-type",
            "rlib",
            "--edition",
            "2024",
        ])
        .arg(&workspace_source)
        .arg("--extern")
        .arg(format!("required_ir_dep={}", dependency_rlib.display()))
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .env("CARGO_PRIMARY_PACKAGE", "1")
        .current_dir(temp.path())
        .output()
        .expect("run workspace rustc unit");

    assert!(
        !workspace_output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&workspace_output.stdout),
        String::from_utf8_lossy(&workspace_output.stderr)
    );
    let stderr = String::from_utf8_lossy(&workspace_output.stderr);
    assert!(
        stderr.contains("error: failed to load required dependency artifact facts"),
        "stderr:\n{stderr}"
    );
    assert_eq!(
        stderr
            .matches("failed to load required dependency artifact facts")
            .count(),
        1,
        "missing required facts should emit exactly one tool error\nstderr:\n{stderr}"
    );
}

#[test]
fn cargo_frontend_fails_when_dependency_analysis_cannot_be_cached() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture = temp.path().join("dependency_identity");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/dependency_identity"),
        &fixture,
    )
    .expect("copy fixture");
    let cache_dir = temp.path().join("cache");
    fs::create_dir(&cache_dir).expect("create cache directory");
    fs::write(cache_dir.join("artifacts"), "occupied").expect("block artifact directory");

    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let _cargo_guard = lock_nested_cargo();
    let output = command
        .args(["--cache-dir"])
        .arg(&cache_dir)
        .args(["--color", "never"])
        .current_dir(fixture.join("app"))
        .output()
        .expect("run cargo frontend");

    assert!(
        !output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("error: failed to write analysis cache"),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn direct_driver_fails_when_required_artifact_facts_cannot_be_cached() {
    let temp = tempfile::tempdir().expect("temp dir");
    let cache_file = temp.path().join("not-a-cache-directory");
    fs::write(&cache_file, "occupied").expect("write cache file");
    let fixture = repo_root().join("tests/fixtures/direct_panic");
    let source = fixture.join("src/lib.rs");
    let manifest = fixture.join("sniff-test.toml");
    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let mut command = Command::new(driver);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--manifest"])
        .arg(manifest)
        .args(["--cache-dir"])
        .arg(&cache_file)
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "direct_cache_failure",
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .current_dir(temp.path())
        .output()
        .expect("run driver");

    assert!(
        !output.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error: failed to write analysis cache"),
        "stderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches("failed to write analysis cache").count(),
        1,
        "cache persistence should emit exactly one tool error\nstderr:\n{stderr}"
    );
}

#[test]
fn unknown_manifest_entries_suggest_regeneration_once() {
    let repo = repo_root();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    for (config, diagnostic) in [
        (
            "\n[analysis]\nold-option = true",
            "unknown field `old-option`",
        ),
        ("\n[obsolete]", "unknown effect section `obsolete`"),
        // `direct_panic`'s config already ends in `[panic.lints.operations]`.
        ("\nold-op = 'warn'", "panic.lints.operations.old-op"),
    ] {
        let (output, _, _temp) = run_case(
            &repo,
            &binary,
            "unknown_manifest_entry",
            "direct_panic",
            &Case::new().config_append(config),
        );
        let stderr = output.stderr;
        assert!(stderr.contains(diagnostic), "{stderr}");
        assert_eq!(
            stderr.matches("cargo sniff-test init --force").count(),
            1,
            "{stderr}"
        );
        assert!(
            stderr.contains("may overwrite your existing configuration"),
            "{stderr}"
        );
    }
}

#[test]
fn invalid_config_is_rendered_once_by_cargo_frontend() {
    let temp = tempfile::tempdir().expect("temp dir");
    fs::create_dir(temp.path().join("src")).expect("create source directory");
    fs::write(
        temp.path().join("Cargo.toml"),
        "[package]\nname = \"invalid-config\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("write Cargo manifest");
    fs::write(temp.path().join("src/lib.rs"), "pub fn valid() {}\n").expect("write source");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(&manifest, "[analysis]\nshow-full-call-traces = true\n")
        .expect("write invalid config");
    let manifest = manifest.canonicalize().expect("canonicalize manifest");
    let _cargo_guard = lock_nested_cargo();
    for color in ["never", "auto", "always"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cargo-sniff-test"));
        clean_cargo_package_env(&mut command);
        let output = command
            .args(["--color", color])
            .current_dir(temp.path())
            .output()
            .expect("run cargo frontend");
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stderr.contains("\x1b["), color == "always", "{stderr}");
        assert_eq!(
            stderr.matches("failed to load configuration").count(),
            1,
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("{}:2:1", manifest.display())),
            "{stderr}"
        );
        assert!(stderr.contains("^^^^^^^^^^^^^^^^^^^^^"), "{stderr}");
        assert_eq!(
            stderr
                .matches("unknown field `show-full-call-traces`")
                .count(),
            1,
            "{stderr}"
        );
        assert_eq!(
            stderr.matches("cargo sniff-test init --force").count(),
            1,
            "{stderr}"
        );
    }
}

#[test]
fn invalid_config_is_rendered_by_driver_boundary() {
    let temp = tempfile::tempdir().expect("temp dir");
    let manifest = temp.path().join("sniff-test.toml");
    fs::write(&manifest, "invalid = [").expect("write invalid manifest");
    let source = repo_root().join("tests/fixtures/direct_panic/src/lib.rs");
    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let mut command = Command::new(driver);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--manifest"])
        .arg(&manifest)
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "invalid_config",
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .current_dir(temp.path())
        .output()
        .expect("run driver");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with("error: failed to load configuration\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("{}:1:12", manifest.display())),
        "{stderr}"
    );
    assert_eq!(stderr.matches("invalid array").count(), 1, "{stderr}");
    assert!(stderr.contains("expected `]`"), "{stderr}");
    assert!(
        !stderr.contains("cargo sniff-test init --force"),
        "{stderr}"
    );
}

#[test]
fn standalone_direct_driver_ignores_ambient_cargo_scope_environment() {
    let temp = tempfile::tempdir().expect("temp dir");
    let cargo_manifest = temp.path().join("missing/Cargo.toml");
    let source = repo_root().join("tests/fixtures/direct_panic/src/lib.rs");
    let driver = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let mut command = Command::new(driver);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--message-format", "json", "--color", "never", "--"])
        .args([
            "--crate-name",
            "invalid_cargo_manifest",
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .env("CARGO_MANIFEST_PATH", &cargo_manifest)
        .env("CARGO_PRIMARY_PACKAGE", "1")
        .current_dir(temp.path())
        .output()
        .expect("run driver");

    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("standalone workspace report");
    assert_eq!(report["artifact"]["crate-name"], "invalid_cargo_manifest");
}

#[test]
fn init_subcommand_writes_example_manifest() {
    let temp = tempfile::tempdir().expect("temp dir");
    let manifest = temp.path().join("custom-sniff-test.toml");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["init", "--manifest"])
        .arg(&manifest)
        .current_dir(temp.path())
        .output()
        .expect("run init");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(manifest).expect("read generated manifest"),
        include_str!("../../sniff-test-core/example-manifest.toml")
    );
}

#[test]
fn init_subcommand_reports_error_chain() {
    let temp = tempfile::tempdir().expect("temp dir");
    let manifest = temp.path().join("missing-parent/sniff-test.toml");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let output = Command::new(binary)
        .args(["init", "--manifest"])
        .arg(&manifest)
        .output()
        .expect("run init");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.starts_with(&format!(
            "error: failed to write `{}`\n\nCaused by:\n    ",
            manifest.display()
        )),
        "stderr: {stderr}"
    );
}

#[test]
fn cargo_subcommand_token_is_accepted() {
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let output = Command::new(binary)
        .args(["sniff-test", "--help"])
        .output()
        .expect("run help");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Usage: cargo sniff-test"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("--debug"), "stdout: {stdout}");
    assert!(!stdout.contains("--release"), "stdout: {stdout}");
}

#[test]
fn cargo_frontend_rejects_explicit_missing_manifest() {
    let temp = tempfile::tempdir().expect("temp dir");
    let manifest = temp.path().join("missing-sniff-test.toml");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let output = command
        .args(["--manifest"])
        .arg(&manifest)
        .current_dir(repo_root().join("tests/fixtures/direct_panic"))
        .output()
        .expect("run cargo frontend");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr,
        format!(
            "error: manifest path `{}` does not exist\n",
            manifest.display()
        )
    );
}

#[test]
fn direct_driver_rejects_explicit_missing_manifest() {
    let temp = tempfile::tempdir().expect("temp dir");
    let manifest = temp.path().join("missing-sniff-test.toml");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let output = Command::new(binary)
        .args(["--manifest"])
        .arg(&manifest)
        .args(["--", "--version"])
        .output()
        .expect("run direct driver");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr,
        format!(
            "error: manifest path `{}` does not exist\n",
            manifest.display()
        )
    );
}

#[test]
fn direct_driver_rejects_manifest_directory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_sniff-test-driver"));
    let output = Command::new(binary)
        .args(["--manifest"])
        .arg(temp.path())
        .args(["--", "--version"])
        .output()
        .expect("run direct driver");

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "error: manifest path `{}` is a directory but expected a file\n",
            temp.path().display()
        )
    );
}

struct PolicyReinterpretationFixture {
    dependency_source: PathBuf,
    dependency_rlib: PathBuf,
    workspace_source: PathBuf,
    allow_manifest: PathBuf,
    deny_manifest: PathBuf,
    cache_dir: PathBuf,
}

impl PolicyReinterpretationFixture {
    fn new(root: &Path) -> Self {
        let dependency_source = root.join("policy_dependency.rs");
        fs::write(
            &dependency_source,
            "pub fn indexed(values: &[u8], index: usize) -> u8 { values[index] }\n",
        )
        .expect("write dependency source");
        let dependency_rlib = root.join("libpolicy_dependency.rlib");
        let workspace_source = root.join("policy_workspace.rs");
        fs::write(
            &workspace_source,
            "pub fn workspace_root(values: &[u8], index: usize) -> u8 {\n\
             policy_dependency::indexed(values, index)\n\
         }\n",
        )
        .expect("write workspace source");

        let allow_manifest = root.join("allow.toml");
        fs::write(
            &allow_manifest,
            "[analysis]\n\
             report-roots = [\"policy_workspace::workspace_root\"]\n\
             \n\
             [panic.lints]\n\
             operation = \"allow\"\n",
        )
        .expect("write allow manifest");
        let deny_manifest = root.join("deny.toml");
        fs::write(
            &deny_manifest,
            "[analysis]\n\
             report-roots = [\"policy_workspace::workspace_root\"]\n\
             \n\
             [panic.lints]\n\
             operation = \"deny\"\n",
        )
        .expect("write deny manifest");

        Self {
            dependency_source,
            dependency_rlib,
            workspace_source,
            allow_manifest,
            deny_manifest,
            cache_dir: root.join("cache"),
        }
    }
}

fn run_dependency_unit(
    current_dir: &Path,
    cache_dir: &Path,
    crate_name: &str,
    source: &Path,
    artifact: Option<&Path>,
    message_format: &str,
    rustc_args: &[&str],
) -> Output {
    let mut command = direct_driver_command();
    command
        .arg("--dependency")
        .args(["--cache-dir"])
        .arg(cache_dir)
        .args(["--message-format", message_format, "--color", "never", "--"])
        .args([
            "--crate-name",
            crate_name,
            "--crate-type",
            "rlib",
            "--edition",
            "2024",
        ])
        .arg(source);
    if let Some(artifact) = artifact {
        command.arg("-o").arg(artifact);
    }
    command
        .args(["--sysroot", rustc_sysroot().as_str()])
        .args(rustc_args)
        .current_dir(current_dir)
        .output()
        .expect("run dependency rustc unit")
}

fn run_workspace_unit(
    current_dir: &Path,
    cache_dir: &Path,
    manifest: &Path,
    crate_name: &str,
    source: &Path,
    message_format: &str,
    configure: impl FnOnce(&mut Command),
) -> Output {
    let mut command = direct_driver_command();
    command
        .args(["--manifest"])
        .arg(manifest)
        .args(["--cache-dir"])
        .arg(cache_dir)
        .args(["--message-format", message_format, "--color", "never", "--"])
        .args([
            "--crate-name",
            crate_name,
            "--crate-type",
            "lib",
            "--edition",
            "2024",
        ])
        .arg(source)
        .args(["--sysroot", rustc_sysroot().as_str(), "-Zno-codegen"])
        .env("CARGO_PRIMARY_PACKAGE", "1");
    configure(&mut command);
    command
        .current_dir(current_dir)
        .output()
        .expect("run workspace rustc unit")
}

fn direct_driver_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sniff-test-driver"));
    clean_cargo_package_env(&mut command);
    command
}

fn artifact_cache_for_crate(cache_dir: &Path, crate_name: &str) -> PathBuf {
    let matches = artifact_caches_for_crate(cache_dir, crate_name);
    match matches.as_slice() {
        [path] => path.clone(),
        [] => panic!("no artifact cache found for crate `{crate_name}`"),
        paths => panic!("multiple artifact caches found for crate `{crate_name}`: {paths:?}"),
    }
}

fn artifact_caches_for_crate(cache_dir: &Path, crate_name: &str) -> Vec<PathBuf> {
    let artifacts = cache_dir.join("artifacts");
    fs::read_dir(&artifacts)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", artifacts.display()))
        .filter_map(|entry| {
            let path = entry.expect("read artifact cache entry").path();
            let source = fs::read(&path).expect("read artifact cache");
            let cache: serde_json::Value =
                serde_json::from_slice(&source).expect("artifact cache should contain JSON");
            (cache["artifact"]["crate-name"] == crate_name).then_some(path)
        })
        .collect()
}

fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_silent_success(output: &Output, context: &str) {
    assert_success(output, context);
    assert!(
        output.stdout.is_empty() && output.stderr.is_empty(),
        "{context} was not silent\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_denied_dependency_bounds_check(report: &serde_json::Value) {
    let findings = report["findings"]
        .as_array()
        .expect("workspace findings should be an array");
    assert!(
        findings.iter().any(|finding| {
            finding["level"] == "deny"
                && finding["kind"] == "effect"
                && finding["effect"] == "panic"
                && finding["finding"] == "concrete-operation"
                && finding["operation"] == "bounds-check"
                && finding["function"]
                    .as_str()
                    .is_some_and(|path| path.contains("policy_dependency::indexed"))
        }),
        "deny policy should reinterpret the cached dependency assertion:\n{report:#}"
    );
}

impl Case {
    fn new() -> Self {
        Self {
            working_dir: None,
            config_append: "",
            args: &[],
            rustflags: None,
        }
    }

    fn working_dir(mut self, working_dir: &'static str) -> Self {
        self.working_dir = Some(working_dir);
        self
    }

    fn config_append(mut self, config_append: &'static str) -> Self {
        self.config_append = config_append;
        self
    }

    fn args(mut self, args: &'static [&'static str]) -> Self {
        self.args = args;
        self
    }

    fn rustflags(mut self, rustflags: &'static str) -> Self {
        self.rustflags = Some(rustflags);
        self
    }
}

fn run_case(
    repo: &Path,
    binary: &Path,
    name: &str,
    fixture_name: &str,
    case: &Case,
) -> (CommandOutput, PathBuf, tempfile::TempDir) {
    let fixture = repo.join("tests/fixtures").join(fixture_name);
    assert!(
        fixture.exists(),
        "{name} ({fixture_name}): missing fixture {}",
        fixture.display()
    );

    let temp = tempfile::Builder::new()
        .prefix(&format!("sniff-test-cli-{name}-"))
        .tempdir()
        .unwrap_or_else(|error| panic!("{name}: failed to create temp dir: {error}"));
    let root = temp.path().join(fixture_name);
    copy_fixture_dir(&fixture, &root)
        .unwrap_or_else(|error| panic!("{name}: failed to copy fixture: {error}"));

    if !case.config_append.is_empty() {
        let config = root.join("sniff-test.toml");
        let existing = fs::read_to_string(&config)
            .unwrap_or_else(|error| panic!("{name}: failed to read config: {error}"));
        fs::write(config, existing + case.config_append)
            .unwrap_or_else(|error| panic!("{name}: failed to update config: {error}"));
    }

    let working_dir = root.join(case.working_dir.unwrap_or(""));
    let _cargo_guard = lock_nested_cargo();
    let output = run_cargo_sniff_test(binary, &working_dir, name, case);
    (output, root, temp)
}

fn run_cargo_sniff_test(
    binary: &Path,
    working_dir: &Path,
    name: &str,
    case: &Case,
) -> CommandOutput {
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    if let Some(rustflags) = case.rustflags {
        command.env("RUSTFLAGS", rustflags);
    }
    let output = command
        .args(["--color", "never"])
        .args(case.args)
        .current_dir(working_dir)
        .output()
        .unwrap_or_else(|error| panic!("{name}: failed to run {}: {error}", binary.display()));
    CommandOutput::from_output(output)
}

fn assert_json_keys_absent(value: &serde_json::Value, forbidden: &[&str]) {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                assert!(
                    !forbidden.contains(&key.as_str()),
                    "serialized artifact facts contains forbidden `{key}` field"
                );
                assert_json_keys_absent(value, forbidden);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                assert_json_keys_absent(value, forbidden);
            }
        }
        _ => {}
    }
}

fn artifact_marker_count(cache: &serde_json::Value) -> usize {
    cache["facts"]["functions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|function| function["markers"].as_array())
        .map(Vec::len)
        .sum()
}

#[test]
fn stale_source_override_for_loaded_file_without_definitions_fails_closed() {
    let temp = tempfile::tempdir().expect("temp dir");
    fs::create_dir(temp.path().join("src")).expect("create source directory");
    fs::write(
        temp.path().join("Cargo.toml"),
        "[package]\nname = \"stale-source-override\"\nversion = \"1.2.3\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .expect("write Cargo manifest");
    fs::write(temp.path().join("src/lib.rs"), "mod retired;\n").expect("write library source");
    fs::write(
        temp.path().join("src/retired.rs"),
        "pub struct FormerFunction;\n",
    )
    .expect("write loaded source without definitions");
    fs::write(
        temp.path().join("sniff-test.toml"),
        "[contracts]\noverride-files = [\"override.toml\"]\n",
    )
    .expect("write sniff-test manifest");
    fs::write(
        temp.path().join("override.toml"),
        "[overrides.crates.\"stale_source_override\".\"1.2.3\"]\n\"src/retired.rs:1:1\" = \"# Panics\\n\\n- retired: this definition must still exist.\"\n",
    )
    .expect("write stale source override");

    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let _cargo_guard = lock_nested_cargo();
    let output = command
        .args(["--color", "never"])
        .current_dir(temp.path())
        .output()
        .expect("run cargo frontend");

    assert!(
        !output.status.success(),
        "a stale source override must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "source override `stale_source_override:1.2.3/src/retired.rs:1:1` matched no definition"
        ),
        "stderr:\n{stderr}"
    );
}

#[test]
fn source_overrides_reject_stale_dependency_source_facts() {
    let temp = tempfile::tempdir().expect("temporary fixture directory");
    let root = temp.path().join("source_contract_overrides");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_contract_overrides"),
        &root,
    )
    .expect("copy source override fixture");
    let cache_dir = temp.path().join("cache");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let analyze = || {
        let mut command = Command::new(&binary);
        clean_cargo_package_env(&mut command);
        command
            .args(["--color", "never", "--cache-dir"])
            .arg(&cache_dir)
            .current_dir(&root)
            .output()
            .expect("analyze source override fixture")
    };
    let _cargo_guard = lock_nested_cargo();
    assert_success(&analyze(), "initial source override analysis");
    let cache = artifact_cache_for_crate(&cache_dir, "source_contract_dependency");
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&cache).expect("read dependency facts"))
            .expect("dependency cache JSON");
    assert_eq!(
        artifact_marker_count(&document),
        0,
        "exercise a source without markers"
    );
    let source = document["facts"]["source-files"]
        .as_array_mut()
        .expect("source facts")
        .iter_mut()
        .find(|source| source["logical-path"] == "src/lib.rs")
        .expect("package source");
    source["content-hash"] = serde_json::Value::String(String::from("stale-source-hash"));
    fs::write(
        &cache,
        serde_json::to_vec(&document).expect("serialize stale facts"),
    )
    .expect("replace cached source hash");
    let output = analyze();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "stale source override facts were accepted:\n{stderr}"
    );
    assert!(stderr.contains("source override"), "stderr:\n{stderr}");
    assert!(stderr.contains("content hash"), "stderr:\n{stderr}");
}

#[test]
fn source_justification_overrides_resolve_method_lines_and_statements() {
    let temp = tempfile::tempdir().expect("override chain fixture");
    let root = temp.path().join("source_justification_chains");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_chains"),
        &root,
    )
    .unwrap();
    let source = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let line = |text: &str| {
        source
            .lines()
            .position(|value| value.trim() == text)
            .unwrap()
            + 1
    };
    let baseline = vec![
        "chain:documented-obligation:first",
        "chain:documented-obligation:second",
        "statement:documented-obligation:first",
    ];
    let cases = [
        (vec![], baseline),
        (
            vec![line(".first()")],
            vec![
                "chain:documented-obligation:second",
                "statement:documented-obligation:first",
            ],
        ),
        (
            vec![line(".second();")],
            vec![
                "chain:documented-obligation:first",
                "statement:documented-obligation:first",
            ],
        ),
        (
            vec![line("widget")],
            vec![
                "chain:ambiguous-marker:-",
                "statement:documented-obligation:first",
            ],
        ),
        (
            vec![line("let _result = (")],
            vec![
                "chain:documented-obligation:first",
                "chain:documented-obligation:second",
            ],
        ),
        (
            vec![line("widget.first(),")],
            vec![
                "chain:documented-obligation:first",
                "chain:documented-obligation:second",
            ],
        ),
        (
            vec![line(".first()"), line(".second();")],
            vec!["statement:documented-obligation:first"],
        ),
        (
            vec![line("widget"), line(".first()")],
            vec!["statement:documented-obligation:first"],
        ),
    ];
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let cache = temp.path().join("cache");
    let _cargo_guard = lock_nested_cargo();
    for (selected_lines, expected) in cases {
        let mut configured =
            String::from("[overrides.crates.\"source_justification_chains\".\"0.1.0\"]\n");
        for line in &selected_lines {
            writeln!(
                configured,
                "\"src/lib.rs:{line}:{line}\" = \"PANIC: checked\""
            )
            .unwrap();
        }
        fs::write(root.join("override.toml"), configured).unwrap();
        let actual = override_chain_findings(&root, &binary, &cache);
        let expected = expected
            .into_iter()
            .chain([
                "source_link:documented-obligation:second",
                "source_statement:ambiguous-marker:-",
                "operation:concrete-operation:-",
                "ordinary_block:documented-obligation:first",
            ])
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual, expected, "selector lines {selected_lines:?}");
    }
}

#[test]
fn source_justification_override_header_counts_follow_anchor_selection() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source_justification_chains");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_chains"),
        &root,
    )
    .unwrap();
    let source = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let line = source
        .lines()
        .position(|value| value.trim() == "widget")
        .unwrap()
        + 1;
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let cache = temp.path().join("cache");
    let _cargo_guard = lock_nested_cargo();
    for count in 1..=3 {
        let headers = "PANIC: this chain's conditions were checked.\n".repeat(count);
        fs::write(root.join("override.toml"), format!(
            "[overrides.crates.\"source_justification_chains\".\"0.1.0\"]\n\"src/lib.rs:{line}:{line}\" = '''\n{headers}'''\n"
        )).unwrap();
        let findings = override_chain_findings(&root, &binary, &cache);
        assert_eq!(
            findings.contains("chain:ambiguous-marker:-"),
            count != 2,
            "header count {count}: {findings:?}"
        );
        assert!(
            !findings.contains("chain:documented-obligation:first"),
            "{findings:?}"
        );
        assert!(
            !findings.contains("chain:documented-obligation:second"),
            "{findings:?}"
        );
    }
}

#[test]
fn source_justification_overrides_support_operations_and_stop_at_statements() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source_justification_chains");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_chains"),
        &root,
    )
    .unwrap();
    let source = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    let line = |text| {
        source
            .lines()
            .position(|value| value.trim() == text)
            .unwrap()
            + 1
    };
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let cache = temp.path().join("cache");
    let _cargo_guard = lock_nested_cargo();
    for (selected, operation_covered) in [
        ("let value = (", true),
        ("12 / denominator,", true),
        ("{", false),
    ] {
        let selected = line(selected);
        fs::write(root.join("override.toml"), format!(
            "[overrides.crates.\"source_justification_chains\".\"0.1.0\"]\n\"src/lib.rs:{selected}:{selected}\" = \"PANIC: checked\"\n"
        )).unwrap();
        let findings = override_chain_findings(&root, &binary, &cache);
        assert_eq!(
            findings.contains("operation:concrete-operation:-"),
            !operation_covered,
            "{findings:?}"
        );
        assert!(
            findings.contains("ordinary_block:documented-obligation:first"),
            "{findings:?}"
        );
    }
}

#[test]
fn source_justification_overrides_reuse_dependency_statement_anchors() {
    let temp = tempfile::tempdir().unwrap();
    let dependency = temp.path().join("dependency");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_chains"),
        &dependency,
    )
    .unwrap();
    let source = fs::read_to_string(dependency.join("src/lib.rs")).unwrap();
    let line = |text| {
        source
            .lines()
            .position(|value| value.trim() == text)
            .unwrap()
            + 1
    };
    let root = temp.path().join("app");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"override-anchor-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n[dependencies]\nsource-justification-chains = { path = \"../dependency\" }\n").unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn chain(value: &source_justification_chains::Widget) { source_justification_chains::chain(value); }\npub fn statement(value: &source_justification_chains::Widget) { source_justification_chains::statement(value); }\n").unwrap();
    fs::write(
        root.join("sniff-test.toml"),
        "[contracts]\noverride-files = [\"override.toml\"]\n[panic.lints]\ninvocation = \"warn\"\n",
    )
    .unwrap();
    let first = line(".first()");
    let statement = line("let _result = (");
    let configured = format!(
        "[overrides.crates.\"source_justification_chains\".\"0.1.0\"]\n\"src/lib.rs:{first}:{first}\" = \"PANIC: first checked\"\n\"src/lib.rs:{statement}:{statement}\" = \"PANIC: statement checked\"\n"
    );
    fs::write(root.join("override.toml"), &configured).unwrap();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let cache = temp.path().join("cache");
    let _cargo_guard = lock_nested_cargo();
    let expected =
        std::collections::BTreeSet::from([String::from("chain:documented-obligation:second")]);
    assert_eq!(override_chain_findings(&root, &binary, &cache), expected);
    let cached = artifact_cache_for_crate(&cache, "source_justification_chains");
    let original = fs::read(&cached).unwrap();
    fs::write(root.join("override.toml"), "[overrides]\n").unwrap();
    assert_eq!(override_chain_findings(&root, &binary, &cache).len(), 3);
    assert_eq!(fs::read(&cached).unwrap(), original);
    fs::write(root.join("override.toml"), configured).unwrap();
    assert_eq!(override_chain_findings(&root, &binary, &cache), expected);
    assert_eq!(fs::read(&cached).unwrap(), original);
}

fn override_chain_findings(
    root: &Path,
    binary: &Path,
    cache: &Path,
) -> std::collections::BTreeSet<String> {
    let mut command = Command::new(binary);
    clean_cargo_package_env(&mut command);
    let output = command
        .args([
            "--effect",
            "panic",
            "--message-format",
            "json",
            "--color",
            "never",
            "--cache-dir",
        ])
        .arg(cache)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reports = String::from_utf8(output.stdout).unwrap();
    reports
        .lines()
        .flat_map(|line| {
            let report: serde_json::Value = serde_json::from_str(line).unwrap();
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|finding| {
                    let last = |path: &str| path.rsplit("::").next().unwrap().to_owned();
                    format!(
                        "{}:{}:{}",
                        last(finding["root"].as_str().unwrap()),
                        finding["finding"].as_str().unwrap(),
                        last(finding["target"].as_str().unwrap_or("-")),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn source_justification_overrides_are_reapplied_without_contaminating_dependency_caches() {
    let temp = tempfile::tempdir().expect("temporary fixture directory");
    let root = temp.path().join("source_justification_overrides");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_overrides"),
        &root,
    )
    .expect("copy source justification fixture");
    let cache_dir = temp.path().join("cache");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let analyze = || {
        let mut command = Command::new(&binary);
        clean_cargo_package_env(&mut command);
        let output = command
            .args([
                "--message-format",
                "json",
                "--color",
                "never",
                "--cache-dir",
            ])
            .arg(&cache_dir)
            .current_dir(&root)
            .output()
            .expect("analyze fixture");
        assert_eq!(
            output.status.code(),
            Some(101),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reports = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        reports[0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["root"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let _cargo_guard = lock_nested_cargo();
    let overridden = analyze();
    assert_eq!(overridden.len(), 3);
    assert!(overridden.iter().all(|root| root.ends_with("_control")));
    let cache = artifact_cache_for_crate(&cache_dir, "justification_dependency");
    let original_cache = fs::read(&cache).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&original_cache).unwrap();
    assert!(
        document["facts"]["functions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|body| {
                body["markers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|marker| marker["kind"]["role"] != "justification")
            }),
        "injected justifications must not be persisted"
    );
    let path = root.join("override.toml");
    let configured = fs::read_to_string(&path).unwrap();
    fs::write(&path, "[overrides]\n").unwrap();
    let without_overrides = analyze();
    assert_eq!(without_overrides.len(), 6);
    assert_eq!(fs::read(&cache).unwrap(), original_cache);
    fs::write(&path, configured).unwrap();
    assert_eq!(analyze(), overridden);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verify shared physical source and version isolation in the same compiled fixture"
)]
fn source_justification_overrides_isolate_crates_and_versions_sharing_source_files() {
    let temp = tempfile::tempdir().expect("temporary shared-source fixture");
    let root = temp.path().join("source_justification_overrides");
    copy_fixture_dir(
        &repo_root().join("tests/fixtures/source_justification_overrides"),
        &root,
    )
    .expect("copy source justification fixture");
    let source_path = root.join("dependency/src/lib.rs").canonicalize().unwrap();
    let local_source = root.join("src/lib.rs");
    let mut code = fs::read_to_string(&local_source).unwrap();
    writeln!(code, "\n#[path = {source_path:?}]\nmod mirrored;").unwrap();
    writeln!(
        code,
        "pub fn mirrored_control() {{ mirrored::selected(); }}"
    )
    .unwrap();
    fs::write(&local_source, code).unwrap();
    let roots = [
        "local_selected",
        "local_control",
        "named_selected",
        "named_control",
        "dependency_selected",
        "dependency_control",
        "mirrored_control",
    ]
    .map(|name| format!("source_justification_overrides::{name}"));
    let config_path = root.join("sniff-test.toml");
    let config = fs::read_to_string(&config_path).unwrap();
    fs::write(
        &config_path,
        config.replacen(
            "[analysis]",
            &format!(
                "[analysis]\nreport-roots = {}",
                serde_json::to_string(&roots).unwrap()
            ),
            1,
        ),
    )
    .unwrap();
    let cache_dir = temp.path().join("cache");
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let analyze = || {
        let mut command = Command::new(&binary);
        clean_cargo_package_env(&mut command);
        let output = command
            .args([
                "--message-format",
                "json",
                "--color",
                "never",
                "--cache-dir",
            ])
            .arg(&cache_dir)
            .current_dir(&root)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(101),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["root"].as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let _cargo_guard = lock_nested_cargo();
    let overridden = analyze();
    assert_eq!(overridden.len(), 4);
    assert!(overridden.contains("source_justification_overrides::mirrored_control"));
    assert!(!overridden.contains("source_justification_overrides::dependency_selected"));
    let shared_source_id = |crate_name| {
        let cache = artifact_cache_for_crate(&cache_dir, crate_name);
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(cache).unwrap()).unwrap();
        document["facts"]["source-files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["filename"].as_str() == source_path.to_str())
            .expect("both crates compiled the exact same source file")["id"]
            .clone()
    };
    assert_eq!(
        shared_source_id("source_justification_overrides"),
        shared_source_id("justification_dependency")
    );
    let override_path = root.join("override.toml");
    let configured = fs::read_to_string(&override_path).unwrap();
    let mismatched = configured.replace(
        "[overrides.crates.\"justification_dependency\".\"1.2.3\"]",
        "[overrides.crates.\"justification_dependency\".\"1.2.4\"]",
    );
    assert_ne!(configured, mismatched);
    fs::write(&override_path, mismatched).unwrap();
    let mismatched = analyze();
    assert_eq!(mismatched.len(), 5);
    assert!(mismatched.contains("source_justification_overrides::dependency_selected"));
    assert!(mismatched.contains("source_justification_overrides::mirrored_control"));
    assert!(!mismatched.contains("source_justification_overrides::local_selected"));
}
