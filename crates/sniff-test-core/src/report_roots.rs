//! Selection of current-crate functions that should produce reports.
//!
//! Report roots are not the whole reachability graph. They are the starting
//! functions sniff-test analyzes when deciding which effect paths to report.
//! Generic roots are analyzed structurally with identity generic arguments.

use std::collections::{BTreeMap, BTreeSet};

use rustc_data_structures::fx::FxHashMap;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_middle::ty::{Instance, TyCtxt};
use serde::{Deserialize, Serialize};

use crate::artifact::EffectKey;
use crate::namespace::canonical_namespace;

#[derive(Debug, Clone, Copy)]
pub enum ReportRoot<'tcx> {
    /// Monomorphic function that can be analyzed immediately.
    Concrete { instance: Instance<'tcx> },
    /// Generic function analyzed structurally with identity generic arguments.
    Generic { local: LocalDefId },
}

impl<'tcx> ReportRoot<'tcx> {
    #[must_use]
    pub fn def_id(self) -> DefId {
        match self {
            Self::Concrete { instance } => instance.def_id(),
            Self::Generic { local } => local.to_def_id(),
        }
    }

    /// Execution entry for a selected root. Async roots request polling, whereas
    /// ordinary calls to async functions only construct their returned future.
    #[must_use]
    pub fn execution_instance(self, tcx: TyCtxt<'tcx>) -> Instance<'tcx> {
        let instance = match self {
            Self::Concrete { instance } => instance,
            Self::Generic { local } => Instance::new_raw(
                local.to_def_id(),
                rustc_middle::ty::GenericArgs::identity_for_item(tcx, local),
            ),
        };
        if tcx.asyncness(self.def_id()).is_async() {
            for block in tcx.instance_mir(instance.def).basic_blocks.iter() {
                for statement in &block.statements {
                    if let rustc_middle::mir::StatementKind::Assign(assignment) = &statement.kind
                        && let rustc_middle::mir::Rvalue::Aggregate(kind, _) = &assignment.1
                        && let rustc_middle::mir::AggregateKind::Coroutine(def, args) = **kind
                    {
                        return Instance::new_raw(def, args);
                    }
                }
            }
        }
        instance
    }

    #[must_use]
    pub fn kind(self) -> ReportRootKind {
        match self {
            Self::Concrete { .. } => ReportRootKind::Concrete,
            Self::Generic { .. } => ReportRootKind::Generic,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportRootKind {
    Concrete,
    Generic,
}

pub struct ReportRootSelection<'tcx> {
    pub roots: Vec<ReportRoot<'tcx>>,
    pub effects: BTreeMap<String, BTreeSet<EffectKey>>,
}

/// Only effects without a matching selector use the automatic entry points.
#[must_use]
pub fn select_report_roots<'tcx>(
    tcx: TyCtxt<'tcx>,
    tagged: &[(LocalDefId, EffectKey)],
    fallback: &BTreeSet<EffectKey>,
) -> ReportRootSelection<'tcx> {
    let mut selected = FxHashMap::<LocalDefId, BTreeSet<EffectKey>>::default();
    for (local, effect) in tagged {
        selected.entry(*local).or_default().insert(effect.clone());
    }
    if !fallback.is_empty() {
        for local in default_roots(tcx) {
            selected
                .entry(local)
                .or_default()
                .extend(fallback.iter().cloned());
        }
    }
    let mut roots = Vec::with_capacity(selected.len());
    let mut effects = BTreeMap::new();
    for (local, keys) in selected {
        roots.push(report_root(tcx, local));
        effects.insert(canonical_namespace(tcx, local.to_def_id()), keys);
    }
    roots.sort_by_cached_key(|root| canonical_namespace(tcx, root.def_id()));
    ReportRootSelection { roots, effects }
}

fn report_root(tcx: TyCtxt<'_>, local: LocalDefId) -> ReportRoot<'_> {
    if tcx
        .generics_of(local.to_def_id())
        .requires_monomorphization(tcx)
    {
        ReportRoot::Generic { local }
    } else {
        ReportRoot::Concrete {
            instance: Instance::mono(tcx, local.to_def_id()),
        }
    }
}

/// Exported functions plus the local executable entry point.
fn default_roots(tcx: TyCtxt<'_>) -> Vec<LocalDefId> {
    // Effective visibility, not declared: a `pub fn` in a private module is
    // not part of the public API unless something re-exports it, and
    // re-exports count (`is_exported`, not `is_directly_public`).
    let visibility = tcx.effective_visibilities(());
    tcx.hir_body_owners()
        .filter(|local| matches!(tcx.def_kind(*local), DefKind::Fn | DefKind::AssocFn))
        .filter(|local| visibility.is_exported(*local))
        .chain(tcx.entry_fn(()).and_then(|(entry, _)| entry.as_local()))
        .collect()
}
