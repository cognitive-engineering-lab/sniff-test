//! The built-in effects' configuration defaults, read through core's manifest loader.

use sniff_test_core::config::{
    CoverageConfig, EXAMPLE_MANIFEST, EffectConfig, LintLevel, OverflowChecks, SniffTestConfig,
};

use crate::registered_effect_configs;

fn parse(source: &str) -> Result<SniffTestConfig, String> {
    SniffTestConfig::from_manifest_str_with_effects(source, registered_effect_configs())
        .map_err(|error| error.to_string())
}

fn test_config() -> SniffTestConfig {
    SniffTestConfig {
        effects: registered_effect_configs(),
        ..SniffTestConfig::default()
    }
}

fn candidates(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}

fn trusts_boundary(config: &EffectConfig, candidates: &[String]) -> bool {
    config
        .trusted_boundary_namespaces()
        .best_candidates_match(candidates)
        .is_some()
}

#[test]
fn overflow_checks_and_overflow_lint_parse_independently() {
    for (overflow, expected_overflow) in [
        ("profile", OverflowChecks::Profile),
        ("on", OverflowChecks::On),
        ("off", OverflowChecks::Off),
    ] {
        let config = format!(
            "[compiler]\noverflow-checks = \"{overflow}\"\n\
             [panic.lints.operations]\noverflow = \"deny\"\n"
        );
        let parsed =
            parse(&config).expect("compiler behavior and lint policy should be independent");

        assert_eq!(parsed.compiler.overflow_checks, expected_overflow);
        assert_eq!(
            parsed.effect("panic").lints.operations.get("overflow"),
            Some(&LintLevel::Deny)
        );
    }
}

#[test]
fn default_panic_lints_warn_on_unjustified_invocations_and_operations() {
    let lints = test_config().effect("panic").lints.clone();

    assert_eq!(lints.operation, LintLevel::Warn);
    assert_eq!(lints.operations.len(), 13);
    assert_eq!(lints.invocation, LintLevel::Warn);
    assert_eq!(
        test_config().effect("panic").coverage,
        CoverageConfig::default()
    );
    assert_eq!(
        test_config()
            .effect("panic")
            .effective_coverage()
            .unresolved_call_target,
        LintLevel::Allow
    );
}

#[test]
fn unsafe_precondition_macro_is_a_user_overridable_default_ignore() {
    let defaults = test_config().effect("panic").clone();
    assert!(
        defaults
            .ignored_namespaces
            .best_match("core::ub_checks::assert_unsafe_precondition")
            .is_some()
    );

    let disabled = parse("[panic]\nignored-namespaces = []\n")
        .expect("an empty ignore list should be accepted");
    assert!(
        disabled
            .effect("panic")
            .ignored_namespaces
            .best_match("core::ub_checks::assert_unsafe_precondition")
            .is_none()
    );
    assert!(
        defaults
            .ignored_namespaces
            .best_match("sample::assert_unsafe_precondition")
            .is_none()
    );

    let replacement = parse("[panic]\nignored-namespaces = [\"sample::generated::**\"]\n")
        .expect("a custom ignore list should replace the default");
    assert!(
        replacement
            .effect("panic")
            .ignored_namespaces
            .best_match("sample::generated::assert_invariant")
            .is_some()
    );
    assert!(
        replacement
            .effect("panic")
            .ignored_namespaces
            .best_match("core::ub_checks::assert_unsafe_precondition")
            .is_none()
    );
}

#[test]
fn example_manifest_trusts_standard_library_crates_while_empty_config_does_not() {
    let initialized = parse(EXAMPLE_MANIFEST).expect("the example manifest should parse");
    for candidates in [
        candidates(&["core", "core::slice::raw::from_raw_parts"]),
        candidates(&["alloc", "alloc::vec::Vec::<T>::new"]),
        candidates(&["std", "std::collections::hash::map::HashMap::<K, V>::new"]),
    ] {
        assert!(trusts_boundary(initialized.effect("panic"), &candidates));
        assert!(trusts_boundary(initialized.effect("safety"), &candidates));
    }

    let empty = test_config();
    let std_candidates = candidates(&["std", "std::collections::HashMap::new"]);
    assert!(!trusts_boundary(empty.effect("panic"), &std_candidates));
    assert!(!trusts_boundary(empty.effect("safety"), &std_candidates));
}

#[test]
fn default_safety_lints_keep_findings_visible_without_failing() {
    let lints = test_config().effect("safety").lints.clone();

    assert_eq!(
        test_config()
            .effect("safety")
            .effective_coverage()
            .unresolved_call_target,
        LintLevel::Allow
    );
    assert_eq!(lints.invocation, LintLevel::Warn);
    assert_eq!(lints.operation, LintLevel::Warn);
    assert_eq!(lints.operations.len(), 11);
}

#[test]
fn operation_overrides_merge_with_writer_defaults_and_warn_on_typos() {
    let config = parse(
        r#"
        [safety.lints]
        operation = "deny"
        [safety.lints.operations]
        raw-pointer-dereference = "allow"
        raw-pointer-derefernece = "allow"
        "#,
    )
    .expect("valid fields should still load");

    assert_eq!(
        config
            .effect("safety")
            .operation_lint(Some("raw-pointer-dereference")),
        LintLevel::Allow
    );
    assert_eq!(
        config
            .effect("safety")
            .operation_lint(Some("inline-assembly")),
        LintLevel::Deny
    );
    assert_eq!(config.warnings.len(), 1);
    assert_eq!(
        config.warnings[0].field,
        "safety.lints.operations.raw-pointer-derefernece"
    );
    assert!(
        !config
            .effect("safety")
            .lints
            .operations
            .contains_key("raw-pointer-derefernece")
    );
}

#[test]
fn effect_sections_are_keyed_by_registered_effect_name() {
    let config = parse(
        "[panic.lints.operations]\nbounds-check = \"deny\"\n[safety.lints.operations]\ninline-assembly = \"allow\"",
    )
    .expect("registered effect sections should parse");
    assert_eq!(config.effects.len(), 4);
    assert_eq!(
        config.effect("panic").operation_lint(Some("bounds-check")),
        LintLevel::Deny
    );
    assert_eq!(
        config
            .effect("safety")
            .operation_lint(Some("inline-assembly")),
        LintLevel::Allow
    );
    assert!(parse("[panics]").is_err());
    assert!(parse("[allocation]").is_ok());
}

#[test]
fn parses_panic_lint_levels() {
    let config = r#"
        [panic.lints]
        operation = "warn"
        invocation = "allow"

        [panic.coverage]
        unresolved-call-target = "deny"

        [panic.lints.operations]
        bounds-check = "allow"
        overflow = "warn"
        overflow-negation = "deny"
        division-by-zero = "allow"
        remainder-by-zero = "warn"
        misaligned-pointer-dereference = "deny"
        null-pointer-dereference = "allow"
        invalid-enum-construction = "warn"
    "#;

    let parsed = parse(config).expect("manifest should parse");

    assert_eq!(parsed.effect("panic").lints.operation, LintLevel::Warn);
    let overrides = &parsed.effect("panic").lints.operations;
    assert_eq!(overrides.len(), 13);
    for (kind, level) in [
        ("bounds-check", LintLevel::Allow),
        ("overflow", LintLevel::Warn),
        ("overflow-negation", LintLevel::Deny),
        ("division-by-zero", LintLevel::Allow),
        ("remainder-by-zero", LintLevel::Warn),
        ("misaligned-pointer-dereference", LintLevel::Deny),
        ("null-pointer-dereference", LintLevel::Allow),
        ("invalid-enum-construction", LintLevel::Warn),
        // Unlisted operations keep their default.
        ("assertion", LintLevel::Warn),
        ("explicit-panic", LintLevel::Warn),
    ] {
        assert_eq!(overrides.get(kind), Some(&level));
    }
    assert_eq!(parsed.effect("panic").lints.invocation, LintLevel::Allow);
    assert_eq!(
        parsed.effect("panic").operation_lint(Some("bounds-check")),
        LintLevel::Allow
    );
    assert_eq!(parsed.effect("panic").operation_lint(None), LintLevel::Warn);
    assert_eq!(
        parsed.effect("panic").coverage.unresolved_call_target,
        LintLevel::Deny
    );
}

#[test]
fn parses_safety_operation_lint_overrides() {
    let config = r#"
        [safety.lints]
        operation = "deny"

        [safety.lints.operations]
        raw-pointer-dereference = "allow"
        mutable-static-access = "warn"
        extern-static-access = "deny"
        union-field-access = "allow"
        unsafe-field-access = "warn"
        layout-constrained-type-initialization = "deny"
        unsafe-field-initialization = "allow"
        layout-constrained-field-mutation = "warn"
        layout-constrained-field-borrow = "deny"
        inline-assembly = "allow"
        unsafe-binder-cast = "warn"
    "#;

    let parsed = parse(config).expect("manifest should parse");
    let overrides = &parsed.effect("safety").lints.operations;
    assert_eq!(overrides.len(), 11);
    for (kind, level) in [
        ("raw-pointer-dereference", LintLevel::Allow),
        ("mutable-static-access", LintLevel::Warn),
        ("extern-static-access", LintLevel::Deny),
        ("union-field-access", LintLevel::Allow),
        ("unsafe-field-access", LintLevel::Warn),
        ("layout-constrained-type-initialization", LintLevel::Deny),
        ("unsafe-field-initialization", LintLevel::Allow),
        ("layout-constrained-field-mutation", LintLevel::Warn),
        ("layout-constrained-field-borrow", LintLevel::Deny),
        ("inline-assembly", LintLevel::Allow),
        ("unsafe-binder-cast", LintLevel::Warn),
    ] {
        assert_eq!(overrides.get(kind), Some(&level));
    }
    assert_eq!(
        parsed
            .effect("safety")
            .operation_lint(Some("raw-pointer-dereference")),
        LintLevel::Allow
    );
    assert_eq!(
        parsed.effect("safety").operation_lint(None),
        LintLevel::Deny
    );
}

#[test]
fn operation_defaults_serialize_with_overrides() {
    let mut panic_lints = test_config().effect("panic").lints.clone();
    panic_lints
        .operations
        .insert(String::from("bounds-check"), LintLevel::Warn);
    let serialized = toml::to_string(&panic_lints).expect("panic lint config should serialize");
    assert!(serialized.contains("[operations]\n"));
    assert!(serialized.contains("\nbounds-check = \"warn\""));
    assert!(serialized.contains("overflow = \"warn\""));

    let mut safety_lints = test_config().effect("safety").lints.clone();
    safety_lints
        .operations
        .insert(String::from("inline-assembly"), LintLevel::Deny);
    let serialized = toml::to_string(&safety_lints).expect("safety lint config should serialize");
    assert!(serialized.contains("inline-assembly = \"deny\""));
    assert!(serialized.contains("raw-pointer-dereference = \"warn\""));

    assert!(
        toml::to_string(&test_config().effect("panic").lints)
            .expect("default panic lints serialize")
            .contains("[operations]")
    );
}

#[test]
fn example_manifest_preserves_ignored_macro_paths() {
    let config = parse(EXAMPLE_MANIFEST).expect("example manifest should parse");

    assert!(
        config
            .effect("panic")
            .ignored_namespaces
            .best_match("core::ub_checks::assert_unsafe_precondition")
            .is_some()
    );
}
