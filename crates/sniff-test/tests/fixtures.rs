mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use common::{
    COMPILER_DEBUG_FRAGMENTS, CommandOutput, clean_cargo_package_env, copy_fixture_dir,
    lock_nested_cargo, normalize_path, repo_root, rustc_sysroot,
};

struct Case {
    app_crate: bool,
    args: &'static [&'static str],
    denied: bool,
    full_report: bool,
}

impl Case {
    fn new() -> Self {
        Self {
            app_crate: false,
            args: &[],
            denied: false,
            full_report: false,
        }
    }

    fn in_app(mut self) -> Self {
        self.app_crate = true;
        self
    }

    fn args(mut self, args: &'static [&'static str]) -> Self {
        self.args = args;
        self
    }

    fn denied(mut self) -> Self {
        self.denied = true;
        self
    }

    fn full_report(mut self) -> Self {
        self.full_report = true;
        self
    }
}

macro_rules! fixture_cases {
    ($($fixture:literal => { $($case:ident => $spec:expr;)+ })+) => {
        $(
            $(
                #[test]
                fn $case() {
                    run_named_case(stringify!($case), $fixture, &$spec);
                }
            )+
        )+
    };
}

fixture_cases! {
    "untrusted_higher_order" => {
        untrusted_higher_order => Case::new().in_app().denied();
    }
    "function_item_trust_provenance" => {
        function_item_trust_provenance => Case::new().in_app().denied();
    }
    "path_scoped_trust" => {
        path_scoped_trust => Case::new().in_app().denied();
        trusted_crate_covers_implicit_dependencies => Case::new().in_app()
            .args(&["--manifest", "a-only.toml"]);
    }
    "dependency_closure_bodies" => {
        dependency_closure_bodies => Case::new().in_app().denied();
        dependency_nested_closure_bodies => Case::new().in_app()
            .args(&["--manifest", "nested.toml"]).denied();
        dependency_returned_closure_bodies => Case::new().in_app()
            .args(&["--manifest", "returned.toml"]).denied();
        dependency_closure_concrete_dispatch => Case::new().in_app()
            .args(&["--manifest", "dispatch.toml"]).denied();
        dependency_closure_justifications => Case::new().in_app()
            .args(&["--manifest", "justified.toml"]);
    }
    "executable_artifact" => {
        executable_artifact =>
            Case::new().full_report();
    }
    "panic_axioms" => {
        panic_axioms => Case::new().denied();
    }
    "generic_roots" => {
        generic_roots => Case::new().denied();
    }
    "direct_panic" => {
        direct_panic => Case::new().denied();
    }
    "async_runtime_bodies" => {
        async_runtime_bodies => Case::new().denied();
    }
    "target_feature_call_safety" => {
        target_feature_call_safety =>
            Case::new()
                .denied();
    }
    "closure_call_graph" => {
        closure_call_graph => Case::new().denied();
    }
    "custom_index_impl" => {
        custom_index_impl => Case::new();
    }
    "trait_default_method" => {
        trait_default_method => Case::new().denied();
    }
    "dyn_dispatch_call_site" => {
        dyn_dispatch_uses_trait_declaration_contract => Case::new().denied();
    }
    "supertrait_dyn_dispatch" => {
        supertrait_dyn_dispatch => Case::new()
            .denied();
    }
    "source_contract_overrides" => {
        source_contract_overrides_match_only_the_selected_definition => Case::new();
        source_contract_overrides_accept_complete_justifications => Case::new()
            .args(&["--manifest", "justified.toml"]);
        source_contract_overrides_ignore_inactive_selectors => Case::new()
            .args(&["--manifest", "inactive.toml"]);
        source_contract_overrides_apply_to_registered_effects => Case::new()
            .args(&["--manifest", "generic-effects.toml", "--effect", "allocation", "--effect", "file", "--effect", "safety"]);
    }
    "source_justification_overrides" => {
        source_justification_overrides_match_only_selected_sites => Case::new().denied();
        source_justification_overrides_preserve_missing_requirements => Case::new()
            .args(&["--manifest", "partial.toml"]).denied();
        source_justification_overrides_use_source_callsite_probing => Case::new()
            .args(&["--manifest", "source-callsite.toml"]).denied();
        source_justification_overrides_ignore_disabled_effects => Case::new()
            .args(&["--effect", "safety"]);
        source_justification_overrides_preserve_marker_ambiguity => Case::new()
            .args(&["--manifest", "ambiguous.toml"]).denied();
    }
    "source_justification_binary" => {
        source_justification_overrides_ignore_unselected_binary_bodies => Case::new();
    }
    "contract_overrides" => {
        contract_overrides => Case::new();
    }
    "effect_marker_paths" => {
        effect_markers_preserve_path_specific_coverage =>
            Case::new().denied();
    }
    "release_pruning" => {
        release_pruning => Case::new().denied();
    }
    "const_evaluation" => {
        const_evaluation => Case::new();
    }
    "optimizer_pruning" => {
        optimizer_pruning => Case::new();
    }
    "feature_gated" => {
        feature_gated => Case::new()
            .args(&["--", "--features", "dangerous"])
            .denied();
    }
    "suppression" => {
        suppression => Case::new().denied();
    }
    "dependency_obligation" => {
        dependency_obligation => Case::new().in_app();
    }
    "dependency_safety" => {
        dependency_safety => Case::new()
            .in_app()
            .denied();
    }
    "dependency_unsafe_trait_call" => {
        dependency_unsafe_trait_call =>
            Case::new()
                .in_app()
                .denied();
    }
    "partial_effect_requirements" => {
        partial_effect_requirements => Case::new()
            .in_app()
            .denied();
    }
    "dependency_generic_private_panic" => {
        dependency_private_helper_trace =>
            Case::new()
                .in_app()
                .denied();
    }
    "dependency_identity" => {
        dependency_foreign_impl_identity =>
            Case::new()
                .in_app()
                .denied();
    }
    "dependency_generic_local_impl" => {
        dependency_generic_dispatch =>
            Case::new()
                .in_app()
                .denied();
    }
    "dependency_transitive_panic" => {
        dependency_transitive_panic => Case::new()
            .in_app();
    }
    "dependency_transitive_safety" => {
        dependency_transitive_safety => Case::new().in_app();
    }
    "std_trait_impl_glob" => {
        std_trait_impl_glob => Case::new();
    }
    "std_collection_init" => {
        std_collection_init => Case::new();
    }
    "unsafe_ops" => {
        unsafe_ops => Case::new();
    }
    "safety_macro_ignores" => {
        safety_macro_ignores_are_path_local => Case::new().denied();
    }
    "unsafe_closure_inherit" => {
        unsafe_closure_inherit => Case::new();
    }
    "trace_depth_limit" => {
        trace_depth_limit => Case::new();
    }
    "state_budget" => {
        state_budget => Case::new();
    }
    "source_aggregation" => {
        source_aggregation_json_retains_each_report_root => Case::new()
            .denied();
    }
    "indirect_calls" => {
        indirect_calls => Case::new();
    }
    "chain_markers" => {
        chain_markers => Case::new();
    }
    "visibility_roots" => {
        visibility_roots => Case::new().denied();
    }
    "vendored_dep" => {
        vendored_dep => Case::new();
    }
    "safe_markers" => {
        safe_markers => Case::new().denied();
    }
    "justification_above_attr" => {
        justification_above_attr => Case::new();
    }
    "panic_requirements" => {
        panic_requirements => Case::new();
    }
    "ambiguous_markers" => {
        ambiguous_markers => Case::new()
            .denied();
    }
    "ambiguous_safety" => {
        ambiguous_safety => Case::new()
            .denied();
        ambiguous_safety_macro_shared =>
            Case::new()
                .args(&["--manifest", "macro-shared.toml"])
                .denied();
        safety_marker_counts_are_shared_across_generic_instances =>
            Case::new()
                .args(&["--manifest", "generic-instances.toml"]);
    }
    "safety_contract_requirements" => {
        safety_contracts_preserve_call_and_obligation_requirements => Case::new();
    }
    "structured_safety_doc" => {
        structured_safety_docs_require_each_named_justification => Case::new();
    }
    "structured_effect_doc_default" => {
        structured_effect_docs_allow_any_justification_by_default => Case::new();
    }
    "safety_callable_sites" => {
        safety_callable_sites => Case::new();
    }
    "macro_expansion" => {
        macro_expansion => Case::new().denied();
        macro_expansion_source_callsite => Case::new()
            .args(&["--manifest", "source-callsite.toml"])
            .denied();
    }
    "macro_marker_instances" => {
        macro_marker_instances =>
            Case::new()
                .denied();
    }
    "trusted_boundaries" => {
        trusted_boundaries => Case::new();
        trusted_unresolved_boundaries => Case::new()
            .args(&["--manifest", "trusted-unresolved.toml"]);
    }
    "report_roots" => {
        report_roots_public => Case::new().denied();
        report_roots_all => Case::new()
            .args(&["--manifest", "all.toml"])
            .denied();
        report_roots_explicit => Case::new()
            .args(&["--manifest", "explicit.toml"])
            .denied();
    }
}

#[test]
fn binary_report_roots_include_entry_point() {
    let repo = repo_root();
    let cargo = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    for (name, args, expected_roots) in [
        (
            "binary_roots_default",
            &[][..],
            &[
                "binary_report_roots::main",
                "binary_report_roots::unused_public",
            ][..],
        ),
        (
            "binary_roots_public",
            &["--manifest", "public.toml"][..],
            &[
                "binary_report_roots::main",
                "binary_report_roots::unused_public",
            ][..],
        ),
        (
            "binary_roots_public_main",
            &[
                "--manifest",
                "public.toml",
                "--",
                "--features",
                "public-main",
            ][..],
            &[
                "binary_report_roots::main",
                "binary_report_roots::unused_public",
            ][..],
        ),
        (
            "binary_roots_explicit",
            &["--manifest", "explicit.toml"][..],
            &["binary_report_roots::unused_public"][..],
        ),
    ] {
        let messages = run_case(
            &repo,
            &cargo,
            &sysroot,
            name,
            "binary_report_roots",
            &Case::new().args(args),
        );
        let [report] = messages.as_slice() else {
            panic!("{name}: expected one binary report: {messages:?}");
        };
        let findings = report["findings"].as_array().expect("findings array");
        let mut roots = findings
            .iter()
            .map(|finding| finding["root"].as_str().expect("finding root"))
            .collect::<Vec<_>>();
        roots.sort_unstable();
        assert_eq!(roots, expected_roots, "{name}: {findings:?}");
        assert!(findings.iter().all(|finding| finding["effect"] == "panic"));
    }
}

#[test]
fn allocation_effect() {
    let repo = repo_root();
    let cargo = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    let messages = run_case(
        &repo,
        &cargo,
        &sysroot,
        "allocation_effect",
        "allocation_effect",
        &Case::new().args(&["--effect", "allocation"]),
    );
    let [report] = messages.as_slice() else {
        panic!("expected one allocation report: {messages:?}");
    };
    let findings = report["findings"].as_array().expect("findings array");
    let roots = findings
        .iter()
        .filter_map(|finding| finding["root"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for root in [
        "boxed",
        "vector",
        "text",
        "direct",
        "direct_zeroed",
        "custom",
        "custom_allocator",
    ] {
        assert!(
            roots.contains(format!("allocation_effect::{root}").as_str()),
            "{root}: {roots:?}"
        );
    }
    for root in [
        "reallocated",
        "only_grow",
        "only_grow_zeroed",
        "only_shrink",
        "only_custom_realloc",
        "stack_only",
        "only_dealloc",
        "documented",
        "justified",
    ] {
        assert!(
            !roots.contains(format!("allocation_effect::{root}").as_str()),
            "{root}"
        );
    }
    assert!(
        findings
            .iter()
            .all(|finding| finding["effect"] == "allocation")
    );
    assert!(findings.iter().any(|finding| {
        finding["root"] == "allocation_effect::custom"
            && finding["target"]
                .as_str()
                .is_some_and(|target| target.contains("Custom as core::alloc::global::GlobalAlloc"))
    }));
}

#[test]
fn file_effect() {
    let repo = repo_root();
    let cargo = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    let messages = run_case(
        &repo,
        &cargo,
        &sysroot,
        "file_effect",
        "file_fs_calls",
        &Case::new().args(&["--effect", "file"]).denied(),
    );
    let [report] = messages.as_slice() else {
        panic!("expected one file report: {messages:?}");
    };
    let findings = report["findings"].as_array().expect("findings array");
    let operations_for = |root: &str| {
        findings
            .iter()
            .filter(|finding| finding["root"] == format!("file_fs_calls::{root}"))
            .filter_map(|finding| finding["operation"].as_str())
            .collect::<Vec<_>>()
    };
    for (root, operation) in [
        ("write", "write"),
        ("create", "create"),
        ("create_new", "create"),
        ("truncate", "truncate"),
        ("delete", "delete"),
        ("write_all", "write"),
        ("write_direct", "write"),
        ("write_shared", "write"),
        ("through_write_wrapper", "write"),
        ("write_vectored", "write"),
        ("write_all_vectored", "write"),
        ("write_fmt", "write"),
    ] {
        assert!(
            operations_for(root).contains(&operation),
            "{root} did not report {operation}: {findings:?}"
        );
    }
    for root in [
        "read",
        "metadata",
        "through_wrapper",
        "justified",
        "documented",
        "excluded_method",
        "write_to_vec",
        "documented_write",
        "justified_write",
        "justified_fs_write",
    ] {
        assert!(operations_for(root).is_empty(), "{root}: {findings:?}");
    }
    for root in [
        "write",
        "write_direct",
        "write_shared",
        "write_all",
        "write_vectored",
        "write_all_vectored",
        "write_fmt",
    ] {
        assert_eq!(
            operations_for(root).len(),
            1,
            "{root} has duplicate file sources: {findings:?}"
        );
    }
    assert!(findings.iter().all(|finding| finding["effect"] == "file"));
}

#[test]
fn occurrence_propagation() {
    let messages = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "occurrence_propagation",
        "occurrence_propagation",
        &Case::new(),
    );
    let findings = messages[0]["findings"].as_array().unwrap();
    let at = |name: &str| {
        findings
            .iter()
            .filter(|finding| finding["root"] == format!("occurrence_propagation::{name}"))
            .collect::<Vec<_>>()
    };
    assert!(at("outer").is_empty());
    let outer = at("calls_outer");
    assert_eq!(outer.len(), 1, "{findings:#?}");
    assert_eq!(outer[0]["target"], "occurrence_propagation::outer");
    assert!(
        outer[0]["span"]
            .as_str()
            .unwrap()
            .starts_with("src/lib.rs:25:")
    );
    let diamond = at("calls_diamond");
    assert_eq!(diamond.len(), 2, "{findings:#?}");
    let missing: BTreeSet<_> = diamond
        .iter()
        .map(|finding| {
            let requirements = finding["missing-requirements"].as_array().unwrap();
            assert_eq!(requirements.len(), 1);
            requirements[0].as_str().unwrap().split(':').next().unwrap()
        })
        .collect();
    assert_eq!(missing, BTreeSet::from(["nonzero", "positive"]));
    assert_eq!(at("calls_repeated").len(), 1, "{findings:#?}");
}

#[test]
fn deepest_local_justification_survives_joined_paths() {
    let reports = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "deepest_local_justification",
        "local_justification",
        &Case::new().in_app().args(&["-e", "panic"]),
    );
    let report = reports
        .iter()
        .find(|r| r["artifact"]["crate-name"] == "local_sites")
        .unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3, "{findings:#?}");
    let direct = findings
        .iter()
        .find(|finding| finding["root"] == "local_sites::direct_macro")
        .unwrap();
    assert!(direct["anchor-span"].is_string());
    assert_eq!(direct["justification-span"], direct["anchor-span"]);
    let mut lines = BTreeSet::new();
    for finding in findings
        .iter()
        .filter(|finding| finding["root"] == "local_sites::run")
    {
        assert!(
            finding["anchor-span"]
                .as_str()
                .unwrap()
                .contains("src/lib.rs:18:")
        );
        assert!(finding["span"].as_str().unwrap().contains("src/lib.rs:10:"));
        let placement = finding["justification-span"].as_str().unwrap();
        let (_, start) = placement.split_once("src/lib.rs:").unwrap();
        lines.insert(start.split_once(':').unwrap().0);
    }
    assert_eq!(lines, BTreeSet::from(["3", "8"]));
}

#[test]
fn for_iterator_markers() {
    let reports = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "for_iterator_markers",
        "for_iterator_markers",
        &Case::new().args(&["-e", "panic"]),
    );
    let findings = reports[0]["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 2, "{findings:#?}");
    for finding in findings {
        assert_eq!(finding["root"], "for_iterator_markers::unmarked");
        assert_eq!(finding["source-evidence"]["status"], "verified-absent");
    }
}

#[test]
fn higher_order_tunneling() {
    let messages = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "higher_order_tunneling",
        "higher_order_tunneling",
        &Case::new(),
    );
    let findings = messages[0]["findings"].as_array().unwrap();
    let count = |root: &str| {
        findings
            .iter()
            .filter(|finding| finding["root"] == format!("higher_order_tunneling::{root}"))
            .count()
    };
    assert_eq!(count("entry"), 0, "{findings:#?}");
    assert_eq!(count("justified_callback"), 0, "{findings:#?}");
    assert_eq!(count("nested"), 0, "{findings:#?}");
    assert_eq!(count("documented_callback"), 0, "{findings:#?}");
    assert_eq!(count("reused"), 0, "{findings:#?}");
    assert_eq!(count("justified_function_item"), 0, "{findings:#?}");
    assert_eq!(count("distinct_callbacks"), 2, "{findings:#?}");
    for root in ["justified_upstream", "accepted_supplier_contract"] {
        assert_eq!(count(root), 0, "{findings:#?}");
    }
    let has_finding = |root: &str, function: &str| {
        findings.iter().any(|finding| {
            finding["root"] == format!("higher_order_tunneling::{root}")
                && finding["function"] == format!("higher_order_tunneling::{function}")
        })
    };
    assert!(
        has_finding("same_item_in_both_slots", "boom"),
        "{findings:#?}"
    );
    assert!(has_finding("open_callback", "boom"), "{findings:#?}");
    for (root, target) in [
        ("open_supplier_contract", "documented_supplier"),
        ("open_upstream_contract", "documented_upstream"),
    ] {
        assert_eq!(count(root), 1, "{findings:#?}");
        assert!(
            findings.iter().any(|finding| {
                finding["root"] == format!("higher_order_tunneling::{root}")
                    && finding["finding"] == "documented-obligation"
                    && finding["target"] == format!("higher_order_tunneling::{target}")
            }),
            "{findings:#?}"
        );
    }
}

#[test]
fn destructor_effects_propagate_through_drop_edges() {
    let reports = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "destructor_effects_propagate_through_drop_edges",
        "drop_edges",
        &Case::new(),
    );
    let [report] = reports.as_slice() else {
        panic!("expected one workspace report");
    };
    let findings = report["findings"].as_array().expect("findings");
    assert!(
        findings.iter().any(|finding| {
            finding["root"] == "drop_edges::implicit_drop"
                && finding["effect"] == "panic"
                && finding["finding"] == "concrete-invocation"
                && finding["anchor-span"]
                    .as_str()
                    .is_some_and(|span| span.starts_with("src/lib.rs:"))
        }),
        "{findings:#?}"
    );
    assert!(
        !findings.iter().any(|finding| {
            (finding["root"] == "drop_edges::implicit_drop" && finding["effect"] == "safety")
                || finding["root"] == "drop_edges::justified_drop"
        }),
        "{findings:#?}"
    );
    let explicit_safety = findings
        .iter()
        .filter(|finding| {
            finding["root"] == "drop_edges::explicit_drop" && finding["effect"] == "safety"
        })
        .collect::<Vec<_>>();
    let [obligation] = explicit_safety.as_slice() else {
        panic!("expected one explicit safety obligation, got {findings:#?}");
    };
    assert_eq!(
        obligation["finding"], "documented-obligation",
        "{findings:#?}"
    );
    assert_eq!(obligation["target"], "core::ptr::drop_in_place");
}

fn run_named_case(name: &'static str, fixture_name: &'static str, case: &Case) {
    let repo = repo_root();
    let cargo = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    let messages = run_case(&repo, &cargo, &sysroot, name, fixture_name, case);
    if case.full_report {
        insta::assert_json_snapshot!(name, messages);
    } else {
        let [report] = messages.as_slice() else {
            panic!("{name}: expected one workspace report, got {messages:?}");
        };
        insta::assert_json_snapshot!(name, report["findings"]);
    }
}

#[test]
fn marker_resolution_preserves_line_and_statement_levels() {
    let reports = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "marker_resolution_preserves_line_and_statement_levels",
        "chain_markers",
        &Case::new().args(&["--effect", "panic"]),
    );
    let [report] = reports.as_slice() else {
        panic!("expected one workspace report")
    };
    let findings = report["findings"].as_array().expect("findings");
    // The marked line, multiline let/let-else statements, and block tails must
    // all discharge their obligations. Two separate markers in one tuple
    // must not become ambiguous through statement fallback.
    let actual = findings
        .iter()
        .map(|finding| {
            (
                finding["root"].as_str().expect("root"),
                finding["finding"].as_str().expect("finding"),
            )
        })
        .collect::<BTreeSet<_>>();
    let expected = BTreeSet::from([
        (
            "chain_markers::marked_and_unmarked_chain_links",
            "documented-obligation",
        ),
        (
            "chain_markers::whole_statement_marker_is_ambiguous",
            "ambiguous-marker",
        ),
    ]);
    assert_eq!(actual, expected, "{findings:#?}");
    assert_eq!(findings.len(), 2, "{findings:#?}");
}

fn run_case(
    repo: &Path,
    cargo: &Path,
    sysroot: &str,
    name: &str,
    fixture_name: &str,
    case: &Case,
) -> Vec<Value> {
    let fixture = repo.join("tests/fixtures").join(fixture_name);
    assert!(
        fixture.exists(),
        "{name} ({fixture_name}): missing fixture {}",
        fixture.display()
    );

    let temp = tempfile::Builder::new()
        .prefix(&format!("sniff-test-{name}-"))
        .tempdir()
        .unwrap_or_else(|error| panic!("{name}: failed to create temp dir: {error}"));
    let root = temp.path().join(fixture_name);
    copy_fixture_dir(&fixture, &root)
        .unwrap_or_else(|error| panic!("{name}: failed to copy fixture: {error}"));

    let output = {
        let _cargo_guard = lock_nested_cargo();
        let crate_dir = if case.app_crate {
            root.join("app")
        } else {
            root.clone()
        };
        let mut command = Command::new(cargo);
        clean_cargo_package_env(&mut command);
        let output = command
            .args(["--message-format", "json", "--color", "never"])
            .args(case.args)
            .current_dir(crate_dir)
            .output()
            .unwrap_or_else(|error| panic!("{name}: failed to run {}: {error}", cargo.display()));
        CommandOutput::from_output(output)
    };
    let expected_exit = if case.denied { 101 } else { 0 };
    assert_eq!(
        output.status.code(),
        Some(expected_exit),
        "{name} ({fixture_name}): command exited {:?}, expected {}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        expected_exit,
        output.stdout,
        output.stderr
    );
    if case.denied {
        assert!(
            output.stderr.contains("error:"),
            "{name} ({fixture_name}): denied findings must fail through rustc/Cargo\nstderr:\n{}",
            output.stderr
        );
    }

    parse_messages(&output, &root, sysroot, name, fixture_name)
}

fn parse_messages(
    output: &CommandOutput,
    root: &Path,
    sysroot: &str,
    name: &str,
    fixture_name: &str,
) -> Vec<Value> {
    let mut messages = output
        .stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut value = serde_json::from_str::<Value>(line).unwrap_or_else(|error| {
                panic!("{name} ({fixture_name}): invalid JSON line: {error}\n{line}")
            });
            normalize_json(&mut value, root, sysroot);
            assert_finding_discriminators(&value);
            value
        })
        .collect::<Vec<_>>();
    assert!(
        !messages.is_empty(),
        "{name} ({fixture_name}): no JSON messages emitted"
    );

    // Ordering is not the contract here; Cargo/rustc can interleave reports.
    messages.sort_by_key(message_sort_key);
    messages
}

fn assert_finding_discriminators(report: &Value) {
    let Some(findings) = report.get("findings").and_then(Value::as_array) else {
        return;
    };
    for finding in findings {
        let kind = finding["kind"]
            .as_str()
            .expect("finding kind should be a string");
        assert!(
            !matches!(
                kind,
                "cached-dependency-panic"
                    | "ambiguous-effect-marker"
                    | "ambiguous-effect-requirement"
                    | "analysis-incomplete"
            ),
            "finding `{kind}` must use the workspace interpreter's policy-domain discriminator: \
             {finding}"
        );
        let rendered = finding.to_string();
        for fragment in COMPILER_DEBUG_FRAGMENTS {
            assert!(
                !rendered.contains(fragment),
                "finding `{kind}` contains compiler debug output `{fragment}`: {finding}"
            );
        }
    }
}

fn normalize_json(value: &mut Value, fixture_root: &Path, sysroot: &str) {
    // Keep snapshots about report content, not run-local paths or fingerprints.
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                if key == "rustc-version" {
                    *value = Value::String(String::from("[RUSTC_VERSION]"));
                } else {
                    normalize_json(value, fixture_root, sysroot);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                normalize_json(value, fixture_root, sysroot);
            }
        }
        Value::String(text) => {
            *text = normalize_path(text, fixture_root, "[FIXTURE]");
            *text = normalize_path(text, Path::new(sysroot), "[SYSROOT]");
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn message_sort_key(message: &Value) -> (String, String) {
    let artifact = message.get("artifact").unwrap_or(&Value::Null);
    (
        json_string(message, "reason"),
        json_string(artifact, "crate-name"),
    )
}

fn json_string(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn fixture_copy_excludes_cargo_target_directories() {
    let temp = tempfile::tempdir().expect("temporary directory should be created");
    let source = temp.path().join("source");
    let destination = temp.path().join("destination");
    let nested = source.join("nested");
    let source_module = source.join("src/target");

    fs::create_dir_all(source.join("target")).expect("root target directory should be created");
    fs::create_dir_all(nested.join("target")).expect("nested target directory should be created");
    fs::create_dir_all(&source_module).expect("source module directory should be created");
    fs::write(source.join("Cargo.toml"), "[workspace]").expect("root manifest should be written");
    fs::write(nested.join("Cargo.toml"), "[workspace]").expect("nested manifest should be written");
    fs::write(source.join("Cargo.lock"), "lockfile").expect("fixture lockfile should be written");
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

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verify runtime payload models and their control cases together"
)]
fn runtime_spawn_models_preserve_payloads_contracts_and_receiver_coverage() {
    let repo = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("runtime_spawn_models");
    copy_fixture_dir(&repo.join("tests/fixtures/runtime_spawn_models"), &root).unwrap();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    let _guard = lock_nested_cargo();
    let mut runs = Vec::new();
    for _ in 0..2 {
        let mut command = Command::new(&binary);
        clean_cargo_package_env(&mut command);
        let output = CommandOutput::from_output(
            command
                .current_dir(&root)
                .env("RUSTFLAGS", "--cfg tokio_unstable")
                .args([
                    "-e",
                    "panic",
                    "-e",
                    "safety",
                    "--message-format",
                    "json",
                    "--",
                    "--locked",
                ])
                .output()
                .unwrap(),
        );
        assert!(output.status.success(), "{}", output.stderr);
        runs.push(parse_messages(
            &output,
            &root,
            &sysroot,
            "runtime_spawn_models",
            "runtime_spawn_models",
        ));
    }
    assert_eq!(runs[0], runs[1], "cold and warm reports differ");
    let findings = runs[0]
        .iter()
        .flat_map(|m| m["findings"].as_array().into_iter().flatten())
        .collect::<Vec<_>>();
    let at = |name: &str| {
        findings
            .iter()
            .copied()
            .filter(|f| f["root"] == format!("runtime_spawn_models::{name}"))
            .collect::<Vec<_>>()
    };
    let resume_checks = |name: &str| {
        at(name)
            .into_iter()
            .filter(|finding| {
                finding["operation"]
                    .as_str()
                    .is_some_and(|operation| operation.starts_with("resumed-after-"))
            })
            .collect::<Vec<_>>()
    };
    for root in ["tokio_protocol", "smol_protocol", "spawned_completes"] {
        assert!(
            resume_checks(root).is_empty(),
            "executor-owned checks for {root}: {:?}",
            at(root)
        );
    }
    for root in [
        "manual_protocol",
        "spawned_manual_protocol",
        "thread_manual_protocol",
        "mixed_protocol",
    ] {
        assert!(
            !resume_checks(root).is_empty(),
            "missing manual-poll checks for {root}: {:?}",
            at(root)
        );
    }
    for (root, target_fragment) in [
        ("tokio_protocol", "::unwrap"),
        ("tokio_protocol", "panicking::panic"),
        ("smol_protocol", "panicking::panic"),
    ] {
        assert!(
            at(root).iter().any(|finding| {
                finding["effect"] == "panic"
                    && finding["target"]
                        .as_str()
                        .is_some_and(|target| target.contains(target_fragment))
                    && finding["anchor-span"].is_string()
            }),
            "missing payload effect {target_fragment} for {root}: {:?}",
            at(root)
        );
    }
    for root in [
        "thread_free",
        "thread_builder",
        "thread_scoped",
        "thread_builder_scoped",
        "thread_generic_wrapper",
        "thread_function_item",
        "thread_nested",
        "tokio_free",
        "tokio_task",
        "tokio_local",
        "tokio_runtime",
        "tokio_handle",
        "tokio_local_set",
        "tokio_join_set",
        "tokio_builder_spawn",
        "tokio_builder_spawn_on",
        "tokio_builder_spawn_local",
        "tokio_builder_spawn_local_on",
        "tokio_join_builder_spawn",
        "tokio_join_builder_spawn_on",
        "tokio_join_builder_spawn_local",
        "tokio_join_builder_spawn_local_on",
        "tokio_join_set_on",
        "tokio_join_set_local",
        "tokio_join_set_local_on",
        "tokio_local_runtime",
        "smol_free",
        "smol_executor",
        "smol_local_executor",
        "smol_static",
        "smol_static_local",
        "nested",
        "generic_wrapper",
    ] {
        assert!(
            at(root)
                .iter()
                .any(|f| f["finding"] == "concrete-invocation"
                    && f["effect"] == "panic"
                    && f["anchor-span"].is_string()),
            "missing payload panic for {root}: {:?}",
            at(root)
        );
    }
    for root in [
        "unpolled",
        "unpolled_documented",
        "unrelated",
        "justified",
        "thread_justified",
        "thread_unsubmitted",
        "thread_unrelated",
    ] {
        assert!(
            at(root).is_empty(),
            "unexpected findings for {root}: {:?}",
            at(root)
        );
    }
    for root in ["safety", "smol_safety", "thread_safety"] {
        assert!(
            at(root).iter().any(|f| f["effect"] == "safety"
                && f["target"] == "runtime_spawn_models::dangerous"
                && f["anchor-span"].is_string()),
            "missing modeled safety effect for {root}: {:?}",
            at(root)
        );
    }
    let source = include_str!("../../../tests/fixtures/runtime_spawn_models/src/lib.rs");
    for (payload, statement) in [
        ("payload", "let first = tokio::spawn(payload());"),
        (
            "other_payload",
            "let second = tokio::spawn(other_payload());",
        ),
    ] {
        let line = source
            .lines()
            .position(|line| line.trim() == statement)
            .unwrap()
            + 1;
        let location = format!("src/lib.rs:{line}:");
        for root in ["two_tasks"] {
            let matching = at(root)
                .into_iter()
                .filter(|f| {
                    f["finding"] == "concrete-invocation"
                        && f["effect"] == "panic"
                        && f["function"]
                            == format!("runtime_spawn_models::{payload}::{{closure#0}}")
                })
                .collect::<Vec<_>>();
            assert!(
                !matching.is_empty(),
                "missing {payload} panic for {root}: {:?}",
                at(root)
            );
            for finding in matching {
                assert!(
                    finding["anchor-span"]
                        .as_str()
                        .is_some_and(|span| span.contains(&location)),
                    "incorrect spawn edge for {payload} in {root}: {finding:#?}"
                );
            }
        }
    }
    assert!(
        at("tokio_free")
            .iter()
            .any(|f| f["finding"] == "documented-obligation"),
        "spawn's own contract disappeared"
    );
    for root in ["own_contract", "thread_contract"] {
        assert!(
            at(root)
                .iter()
                .any(|f| f["finding"] == "documented-obligation" && f["anchor-span"].is_string()),
            "missing payload contract for {root}: {:?}",
            at(root)
        );
        assert!(
            !at(root)
                .iter()
                .any(|f| f["finding"] == "concrete-invocation")
        );
    }
    assert!(
        at("thread_free")
            .iter()
            .any(|f| f["finding"] == "documented-obligation"),
        "thread spawn's own contract disappeared"
    );
    assert!(
        at("thread_unknown")
            .iter()
            .any(|f| f["finding"] == "unresolved-call-target"
                && f["unresolved-call"]["mechanism"] == "opaque"
                && f["anchor-span"] == f["span"]),
        "missing unresolved thread payload coverage: {:?}",
        at("thread_unknown")
    );
    for (payload, statement) in [
        (
            "thread_payload",
            "let first = std::thread::spawn(thread_payload);",
        ),
        (
            "other_thread_payload",
            "let second = std::thread::spawn(other_thread_payload);",
        ),
    ] {
        let line = source
            .lines()
            .position(|line| line.trim() == statement)
            .unwrap()
            + 1;
        let location = format!("src/lib.rs:{line}:");
        let matching = at("two_threads")
            .into_iter()
            .filter(|f| {
                f["finding"] == "concrete-invocation"
                    && f["function"] == format!("runtime_spawn_models::{payload}")
            })
            .collect::<Vec<_>>();
        assert!(!matching.is_empty(), "missing {payload} in two_threads");
        for finding in matching {
            assert!(
                finding["anchor-span"]
                    .as_str()
                    .is_some_and(|span| span.contains(&location)),
                "incorrect thread spawn attribution: {finding:#?}"
            );
        }
    }
    assert!(
        findings.iter().all(|f| !f["function"]
            .to_string()
            .contains("runtime::task::raw::RawTask")),
        "modeled spawn traversed scheduler internals"
    );
    assert!(
        findings
            .iter()
            .all(|f| !f["function"].to_string().contains("thread::lifecycle")),
        "modeled spawn traversed thread implementation internals"
    );
}

#[test]
fn marker_header_counts_match_groups_for_comments_and_overrides() {
    let repo = repo_root();
    let cargo = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    for (manifest, expected) in [
        (
            None,
            vec![
                ("named_missing", "documented-obligation"),
                ("named_missing", "documented-obligation"),
                ("override_sites", "concrete-operation"),
                ("override_sites", "concrete-operation"),
                ("safety_over", "ambiguous-marker"),
                ("source_over", "ambiguous-marker"),
                ("source_under", "ambiguous-marker"),
            ],
        ),
        (Some("1.toml"), vec![("override_sites", "ambiguous-marker")]),
        (Some("2.toml"), vec![]),
        (Some("3.toml"), vec![("override_sites", "ambiguous-marker")]),
    ] {
        let mut case = Case::new();
        if !expected.is_empty() {
            case = case.denied();
        }
        case = match manifest {
            Some("1.toml") => case.args(&["--manifest", "1.toml"]),
            Some("2.toml") => case.args(&["--manifest", "2.toml"]),
            Some("3.toml") => case.args(&["--manifest", "3.toml"]),
            _ => case,
        };
        let messages = run_case(
            &repo,
            &cargo,
            &sysroot,
            "marker_header_counts",
            "marker_counts",
            &case,
        );
        assert_eq!(messages.len(), 1, "{messages:?}");
        let findings = messages[0]["findings"].as_array().unwrap();
        let mut actual = findings
            .iter()
            .map(|finding| {
                (
                    finding["root"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("marker_counts::")
                        .unwrap(),
                    finding["finding"].as_str().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{manifest:?}: {findings:#?}");
        for finding in findings {
            let root = finding["root"].as_str().unwrap();
            let reason = finding["reason"].as_str().unwrap();
            if finding["finding"] == "ambiguous-marker" {
                let (headers, groups) =
                    if root.ends_with("source_under") || manifest == Some("1.toml") {
                        (1, 2)
                    } else if root.ends_with("safety_over") {
                        (2, 1)
                    } else {
                        (3, 2)
                    };
                assert!(reason.contains(&format!("{headers} `//")), "{reason}");
                assert!(reason.contains(&format!("for {groups} ")), "{reason}");
            } else if root.ends_with("named_missing") {
                assert!(
                    finding["missing-requirements"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|requirement| requirement.as_str().unwrap().starts_with("second:")),
                    "{finding}"
                );
            }
        }
    }
}

#[test]
fn dyn_dispatch_consumer_resolves_library_calls_and_preserves_coverage() {
    let repo = repo_root();
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("dyn_dispatch_consumer");
    copy_fixture_dir(&repo.join("tests/fixtures/dyn_dispatch_consumer"), &root).unwrap();
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test"));
    let sysroot = rustc_sysroot();
    let _guard = lock_nested_cargo();
    let run = |manifest: &str, success: bool| {
        let mut command = Command::new(&binary);
        clean_cargo_package_env(&mut command);
        let output = CommandOutput::from_output(
            command
                .current_dir(root.join("app"))
                .args([
                    "-e",
                    "panic",
                    "-e",
                    "safety",
                    "--message-format",
                    "json",
                    "--manifest",
                    manifest,
                ])
                .output()
                .unwrap(),
        );
        assert_eq!(output.status.success(), success, "{}", output.stderr);
        parse_messages(
            &output,
            &root,
            &sysroot,
            "dyn_dispatch_consumer",
            "dyn_dispatch_consumer",
        )
    };
    let cold = run("sniff-test.toml", true);
    let warm = run("sniff-test.toml", true);
    assert_eq!(
        cold, warm,
        "consumer dyn targets must survive a warm dependency cache"
    );
    let findings = cold
        .iter()
        .flat_map(|r| r["findings"].as_array().unwrap())
        .collect::<Vec<_>>();
    for effect in ["panic", "safety"] {
        assert!(
            findings
                .iter()
                .any(|f| f["root"] == "dyn_dispatch_app::main" && f["effect"] == effect),
            "{findings:#?}"
        );
    }
    assert!(
        !findings
            .iter()
            .any(|f| f["root"] == "dyn_dispatch_app::justified"),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["root"] == "dyn_dispatch_app::propagated"
                && f["target"] == "dyn_dispatch_dep::propagated"),
        "{findings:#?}"
    );
    assert!(!format!("{findings:?}").contains("unused"));
    assert!(
        findings
            .iter()
            .any(|f| f["root"] == "dyn_dispatch_app::main"
                && f["function"] == "<dyn_dispatch_app::Risky as dyn_dispatch_dep::Runner>::run"
                && f["anchor-span"].is_string()),
        "{findings:#?}"
    );
    let silent = run("unresolved.toml", true);
    assert!(
        silent
            .iter()
            .all(|r| r["findings"].as_array().unwrap().is_empty()),
        "{silent:#?}"
    );
    let warned = run("unresolved-warn.toml", true);
    let warned = warned
        .iter()
        .flat_map(|r| r["findings"].as_array().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(warned.len(), 2, "{warned:#?}");
    assert!(
        warned.iter().all(|f| f["reason"]
            .as_str()
            .unwrap()
            .contains("unresolved dynamic-dispatch")),
        "{warned:#?}"
    );
    run("unresolved-deny.toml", false);
}

#[test]
fn consumer_instantiated_body_uses_its_owning_context() {
    let messages = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "shim_use_provenance",
        "shim_use_provenance",
        &Case::new().in_app(),
    );
    let findings = messages[0]["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|finding| finding["root"] == "shim_use_app::application_use"),
        "{findings:#?}"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding["root"] == "shim_use_app::vendor_use"),
        "{findings:#?}"
    );
}

#[test]
fn callable_shim_attributes_contract_to_the_instantiating_crate() {
    let messages = run_case(
        &repo_root(),
        &PathBuf::from(env!("CARGO_BIN_EXE_cargo-sniff-test")),
        &rustc_sysroot(),
        "callable_shim_consumer_attribution",
        "callable_shim_consumer_attribution",
        &Case::new().in_app().args(&["-e", "panic"]),
    );
    let findings = messages[0]["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|finding| {
            finding["root"] == "shim_attribution_app::application_supplies_callback"
                && finding["finding"] == "documented-obligation"
                && finding["target"] == "shim_attribution_callback::work"
        }),
        "{findings:#?}"
    );
    assert!(
        findings.iter().all(|finding| {
            finding["root"] == "shim_attribution_app::application_supplies_callback"
        }),
        "{findings:#?}"
    );
}
