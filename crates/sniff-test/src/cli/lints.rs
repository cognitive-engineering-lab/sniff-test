//! Rust-scoped lint levels for effect obligations.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rustc_ast::attr::AttributeExt;
use rustc_ast::visit::Visitor;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::LocalDefId;
use rustc_lint_defs::LintExpectationId;
use rustc_middle::ty::TyCtxt;
use rustc_session::lint::{Level, Lint};
use rustc_span::Ident;
use sniff_test_core::artifact::EffectKey;
use sniff_test_core::config::LintLevel;
use sniff_test_core::effects::EffectRequest;
use sniff_test_core::namespace::canonical_namespace;

pub(super) struct RegisteredEffectLint {
    pub effect: String,
    pub attribute_name: String,
    pub lint: &'static Lint,
}

/// Register every effect under its Rust-identifier spelling.
pub(super) fn registered_effect_lints() -> &'static [RegisteredEffectLint] {
    static LINTS: OnceLock<Vec<RegisteredEffectLint>> = OnceLock::new();
    LINTS.get_or_init(|| {
        let mut names = BTreeSet::new();
        sniff_test_effects::registered_keys()
            .into_iter()
            .map(|effect| {
                let attribute_name = effect.as_str().replace('-', "_");
                assert!(
                    names.insert(attribute_name.clone()),
                    "effect lint names must be unique"
                );
                let name = Box::leak(format!("sniff_test::{attribute_name}").into_boxed_str());
                let lint = Box::leak(Box::new(Lint {
                    name,
                    default_level: Level::Allow,
                    desc: "unmet effect obligations reachable from this function",
                    is_externally_loaded: true,
                    ..Lint::default_fields_for_macro()
                }));
                RegisteredEffectLint {
                    effect: effect.as_str().to_owned(),
                    attribute_name,
                    lint,
                }
            })
            .collect()
    })
}

fn effect_names(attr: &impl AttributeExt) -> impl Iterator<Item = Ident> {
    let items = attr
        .name()
        .filter(|name| {
            matches!(
                name.as_str(),
                "allow" | "warn" | "deny" | "forbid" | "expect"
            )
        })
        .and_then(|_| attr.meta_item_list());
    items.into_iter().flatten().filter_map(|item| {
        let [tool, effect] = &item.meta_item()?.path.segments[..] else {
            return None;
        };
        (tool.ident.name.as_str() == "sniff_test").then_some(effect.ident)
    })
}

fn registered_effect(ident: Ident) -> Option<&'static RegisteredEffectLint> {
    registered_effect_lints()
        .iter()
        .find(|entry| entry.attribute_name == ident.name.as_str())
}

// Validate once per expanded attribute before rustc emits its suppressible
// unknown_lints warning. Even an empty module can carry a misspelled effect.
pub(super) fn validate_effect_names(tcx: TyCtxt<'_>) {
    struct Validator<'tcx>(TyCtxt<'tcx>);

    impl Visitor<'_> for Validator<'_> {
        fn visit_attribute(&mut self, attr: &rustc_ast::Attribute) {
            for name in effect_names(attr) {
                if registered_effect(name).is_some() {
                    continue;
                }
                let valid = registered_effect_lints()
                    .iter()
                    .map(|entry| entry.attribute_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut error = self
                    .0
                    .dcx()
                    .struct_span_err(name.span, format!("unknown sniff-test effect `{name}`"));
                error.help(format!("available effects: {valid}"));
                error.emit();
            }
        }
    }

    let (_, krate) = &*tcx.resolver_for_lowering().borrow();
    Validator(tcx).visit_crate(krate);
}

pub(super) struct ItemLintSelection {
    pub roots: Vec<(LocalDefId, EffectKey)>,
    pub levels: BTreeMap<(String, String), LintLevel>,
    pub expectations: Vec<ItemExpectation>,
}

pub(super) struct ItemExpectation {
    pub root: String,
    pub effect: String,
    pub id: LintExpectationId,
}

pub(super) fn collect_item_lints(tcx: TyCtxt<'_>) -> ItemLintSelection {
    let mut selection = ItemLintSelection {
        roots: Vec::new(),
        levels: BTreeMap::new(),
        expectations: Vec::new(),
    };
    let registered = registered_effect_lints();
    for local in tcx.hir_body_owners() {
        if !matches!(tcx.def_kind(local), DefKind::Fn | DefKind::AssocFn) {
            continue;
        }
        let mut selected = BTreeSet::new();
        let mut ancestor = Some(local.to_def_id());
        while let Some(def_id) = ancestor {
            let Some(owner) = def_id.as_local() else {
                break;
            };
            let owner_hir_id = tcx.local_def_id_to_hir_id(owner);
            for name in tcx.hir_attrs(owner_hir_id).iter().flat_map(effect_names) {
                if let Some(lint) = registered_effect(name) {
                    selected.insert(lint.effect.as_str());
                }
            }
            ancestor = tcx.opt_parent(def_id);
        }
        if selected.is_empty() {
            continue;
        }
        let path = canonical_namespace(tcx, local.to_def_id());
        let hir_id = tcx.local_def_id_to_hir_id(local);
        for effect in selected {
            let lint = registered
                .iter()
                .find(|entry| entry.effect == effect)
                .expect("selected effect lint was registered");
            let lint_level = tcx.lint_level_at_node(lint.lint, hir_id);
            if lint_level.level == Level::Expect
                && let Some(id) = lint_level.lint_id
            {
                selection.expectations.push(ItemExpectation {
                    root: path.clone(),
                    effect: effect.to_owned(),
                    id,
                });
            }
            if lint_level.level != Level::Allow {
                selection.roots.push((local, EffectKey::new(effect)));
            }
            let level = match lint_level.level {
                Level::Allow | Level::Expect => LintLevel::Allow,
                Level::Warn | Level::ForceWarn => LintLevel::Warn,
                Level::Deny | Level::Forbid => LintLevel::Deny,
            };
            selection
                .levels
                .insert((path.clone(), effect.to_owned()), level);
        }
    }
    selection
}

/// An excluded effect is outside this run. Mark its expectations fulfilled so
/// rustc only reports unfulfilled expectations for effects we actually checked.
pub(super) fn fulfill_item_expectations(
    tcx: TyCtxt<'_>,
    expectations: &[ItemExpectation],
    findings: &[sniff_test_diagnostics::findings::Finding],
    request: &EffectRequest,
) {
    let mut fulfilled = Vec::new();
    for expectation in expectations {
        if fulfilled.contains(&expectation.id) {
            continue;
        }
        if !request.admits(&EffectKey::new(&expectation.effect))
            || findings.iter().any(|finding| {
                finding.unmet_item_effect().is_some_and(|(root, effect)| {
                    root == expectation.root && effect == expectation.effect
                })
            })
        {
            tcx.dcx()
                .struct_expect("fulfilled sniff-test effect expectation", expectation.id)
                .emit();
            fulfilled.push(expectation.id);
        }
    }
}
