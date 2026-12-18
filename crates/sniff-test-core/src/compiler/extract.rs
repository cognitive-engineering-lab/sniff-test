//! Policy-neutral extraction of rustc bodies into artifact facts.
//!
//! Reusable artifact extraction enumerates all local bodies for the selected
//! domains. Executable-only extraction starts at report roots. Neither mode
//! consults namespace policy, lint levels, or documentation overrides.
//! Dyn calls use query-local cast evidence. Foreign resolved bodies are stored
//! as consumer overlays, never as replacements in the dependency artifact.

use crate::error::AnalysisError;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use reachability::{
    ArtifactScope, CallableEdgeInfo, DynDispatchVTableEdges, FnPointerEdges, ReachabilityEdge,
    ReachabilityEdgeKind, ReachabilityGraph, ReachabilityHalt, ReachabilityHooks,
    ReachabilityIndex, ReachabilityNodeExpansion, ReachabilityNodeKind, ReachabilityOptions,
    ReachabilityRoot, ReachabilityView, ReachedEdge,
};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LOCAL_CRATE, LocalDefId};
use rustc_middle::mir;
use rustc_middle::ty::adjustment::PointerCoercion;
use rustc_middle::ty::{
    self, AssocContainer, EarlyBinder, GenericArgs, Instance, InstanceKind, TyCtxt, TyKind,
    TypeVisitableExt,
};
use rustc_span::{FileName, Pos, SourceFile, Span, StableSourceFileId};

use super::source::{source_filename, stable_source_file_id};
use crate::artifact::{
    AnnotationFact, AnnotationFactKind, AnnotationProbingFact, AnnotationRole,
    AnnotationSatisfactionFact, AnnotationTargetFact, ArtifactFacts, CallFact, CallId,
    CallKindFact, CallSiteId, CallTargetFact, CallableAdapter, CallableArgument, CallableOrigin,
    CallableParameter, CallbackBoundary, ContractFact, ContractRequirementFact,
    DefinitionSourceFact, EffectContractFact, EffectFact, EffectGroupId, EffectId, EffectKey,
    EffectKind, FunctionAttributesFact, FunctionContractsFact, FunctionFact,
    FunctionFactProvenance, FunctionId, FunctionTargetFact, IndirectCallKindFact,
    InvocationEffectFact, MacroExpansionFact, MarkerId, SourceFileFact, SourceFileId,
    SourceRangeFact, StableDefPathHash, StableInstanceHash, UnverifiedMarkerProbeFact,
    UnverifiedMarkerProbeReason, is_portable_source_path, same_macro_provenance,
};
use crate::config::MarkerProbing;
use crate::contracts::{ContractDocSummary, contract_doc_summary_from_attrs};
use crate::effects::EffectMetadata;
use crate::effects::visit::{
    EffectPassRegistry, HirCallSeed, HirEffectGroupSeed, HirEffectSeed, MirEffectSource,
    RegisteredHirEffectPassOutput, RegisteredHirEffectSeed, RegisteredMirEffectPassOutput,
};
use crate::namespace::{canonical_namespace, namespace_candidates};
use crate::report_roots::ReportRoot;
use crate::source_markers::{
    EffectMarkerBlock, MarkerProbe, effect_edge_marker_block, effect_site_marker_block,
    probe_marker_candidates,
};

/// Failure to produce complete, structurally valid artifact facts for a required body.
/// Extracts every analyzable local function for reusable artifacts, or only
/// root-reachable bodies for executable-only reporting.
///
/// Local closures retain generic defining bodies for cross-crate
/// lookup. Specialized instances, coroutines, and const bodies remain exact.
/// Effect selection participates in extraction. Pass registration uses the
/// static effect definition and does not read the bound reporting config.
pub fn extract_artifact_facts<'tcx>(
    tcx: TyCtxt<'tcx>,
    package_manifest_dir: Option<&Path>,
    selected_effects: &[Box<dyn crate::effects::Effect + '_>],
    report_roots: Option<&[ReportRoot<'tcx>]>,
) -> Result<ArtifactFacts, AnalysisError> {
    let roots = report_roots.map(|roots| {
        roots
            .iter()
            .copied()
            .map(|root| root.execution_instance(tcx))
            .collect::<Vec<_>>()
    });
    let mut reachability = ReachabilityIndex::new(tcx);
    let mut required_owners = if let Some(roots) = roots.as_deref() {
        reachable_local_fn_defs(tcx, &mut reachability, roots)?
    } else {
        analyzable_local_fn_defs(tcx).collect::<Vec<_>>()
    };
    required_owners.retain(|owner| {
        let def = owner.to_def_id();
        let instance = Instance::new_raw(def, GenericArgs::identity_for_item(tcx, def));
        super::runtime_models::RuntimeModels
            .model_call(tcx, instance)
            .is_none()
    });
    let effects = selected_effects
        .iter()
        .map(|effect| effect.metadata().clone())
        .collect::<Vec<_>>();
    let mut pass_registry = EffectPassRegistry::default();
    for effect in selected_effects {
        effect.register_passes(&mut pass_registry);
    }
    if pass_registry.requires_complete_thir() {
        ensure_required_thir_is_available(tcx, &required_owners)?;
    }
    let pass_output = pass_registry.collect_bodies(tcx, &required_owners);

    let mut sources = SourceTable::new(package_manifest_dir.map(Path::to_path_buf));
    let mut bodies = BTreeMap::<FunctionId, PendingBody>::new();
    let mut effect_groups = RawEffectGroupResolver::new(&pass_output);

    for owner in &required_owners {
        let function = FunctionId::generic(StableDefPathHash::from_def_id(tcx, owner.to_def_id()));
        ensure_body(
            tcx,
            &mut sources,
            &mut bodies,
            function,
            owner.to_def_id(),
            FunctionFactProvenance::DefiningArtifact,
            None,
            &effects,
        )?;
    }

    collect_reachability_mode(
        tcx,
        &mut reachability,
        &roots.unwrap_or_else(|| extraction_roots(tcx, &required_owners)),
        extraction_options(),
        &mut sources,
        &mut bodies,
        &mut effect_groups,
        &mut pass_registry,
        &effects,
    )?;

    attach_source_operations(tcx, pass_output.seeds, &mut sources, &mut bodies, &effects)?;

    collect_local_definition_sources(tcx, &mut sources)?;
    sources.record_loaded_package_sources(tcx);

    let functions = bodies
        .into_values()
        .map(PendingBody::finish)
        .collect::<Result<Vec<_>, _>>()?;
    let (source_files, definitions) = sources.into_facts();
    Ok(ArtifactFacts::with_definitions(
        functions,
        source_files,
        definitions,
    ))
}

fn reachable_local_fn_defs<'tcx>(
    tcx: TyCtxt<'tcx>,
    reachability: &mut ReachabilityIndex<'tcx>,
    roots: &[Instance<'tcx>],
) -> Result<Vec<LocalDefId>, AnalysisError> {
    let hooks = super::runtime_models::RuntimeModels;
    let Some(snapshot) = reachability.query_many(
        roots.iter().copied().map(ReachabilityRoot::from),
        &hooks,
        extraction_options(),
    ) else {
        return Ok(Vec::new());
    };
    let view = reachability.graph().view(&snapshot);
    if let Some(halt) = view.halt() {
        return Err(AnalysisError::new(reachability_halt_description(halt)));
    }
    let reached = view
        .nodes()
        .filter(|node| node.expansion() == Some(ReachabilityNodeExpansion::Expanded))
        .filter_map(reachability::ReachedNode::instance)
        .filter_map(|instance| instance.def_id().as_local())
        .collect::<HashSet<_>>();
    Ok(analyzable_local_fn_defs(tcx)
        .filter(|owner| reached.contains(owner))
        .collect())
}

fn collect_local_definition_sources(
    tcx: TyCtxt<'_>,
    sources: &mut SourceTable,
) -> Result<(), AnalysisError> {
    for local in tcx
        .hir_crate_items(())
        .definitions()
        .filter(|local| matches!(tcx.def_kind(*local), DefKind::Fn | DefKind::AssocFn))
    {
        sources.record_definition(tcx, local.to_def_id())?;
    }
    Ok(())
}

fn analyzable_local_fn_defs(tcx: TyCtxt<'_>) -> impl Iterator<Item = LocalDefId> + '_ {
    tcx.hir_body_owners()
        .filter(move |owner| matches!(tcx.def_kind(*owner), DefKind::Fn | DefKind::AssocFn))
}

fn extraction_roots<'tcx>(tcx: TyCtxt<'tcx>, owners: &[LocalDefId]) -> Vec<Instance<'tcx>> {
    let functions = owners.iter().map(|owner| {
        Instance::new_raw(
            owner.to_def_id(),
            GenericArgs::identity_for_item(tcx, *owner),
        )
    });
    // A generic parent's closure call can remain unresolved until downstream
    // instantiation. Extract the source body independently so that consumer
    // MIR can be joined with defining-artifact effect and marker evidence.
    let closures = tcx.hir_body_owners().filter_map(|owner| {
        defining_closure_args(tcx, owner.to_def_id())
            .map(|args| Instance::new_raw(owner.to_def_id(), args))
    });
    let async_bodies = owners
        .iter()
        .filter(|owner| tcx.asyncness(**owner).is_async())
        .map(|owner| ReportRoot::Generic { local: *owner }.execution_instance(tcx));
    functions.chain(closures).chain(async_bodies).collect()
}

fn defining_closure_args(
    tcx: TyCtxt<'_>,
    def_id: DefId,
) -> Option<rustc_middle::ty::GenericArgsRef<'_>> {
    if tcx.def_kind(def_id) != DefKind::Closure {
        return None;
    }
    match tcx
        .type_of(def_id)
        .instantiate_identity()
        .skip_normalization()
        .kind()
    {
        TyKind::Closure(_, args) => Some(args),
        _ => None,
    }
}

fn ensure_required_thir_is_available(
    tcx: TyCtxt<'_>,
    owners: &[LocalDefId],
) -> Result<(), AnalysisError> {
    for owner in owners {
        if tcx.hir_maybe_body_owned_by(*owner).is_none() {
            return Err(AnalysisError::new(format!(
                "required body `{}` is not available",
                canonical_namespace(tcx, owner.to_def_id())
            )));
        }
        if tcx.thir_body(*owner).is_err() {
            return Err(AnalysisError::new(format!(
                "failed to obtain THIR for required body `{}`",
                canonical_namespace(tcx, owner.to_def_id())
            )));
        }
    }
    Ok(())
}

fn extraction_options() -> ReachabilityOptions {
    ReachabilityOptions {
        node_limit: None,
        artifact_scope: ArtifactScope::AllArtifacts,
        dyn_dispatch_vtable_edges: DynDispatchVTableEdges::CallSites,
        fn_pointer_edges: FnPointerEdges::ReifySites,
    }
}

fn reachability_halt_description(halt: &ReachabilityHalt) -> String {
    match halt {
        ReachabilityHalt::NodeLimitReached { limit } => {
            format!("artifact reachability analysis reached the configured node limit ({limit})")
        }
    }
}

const fn reachability_edge_description(kind: ReachabilityEdgeKind) -> &'static str {
    match kind {
        ReachabilityEdgeKind::ModeledCall => "modeled invocation",
        ReachabilityEdgeKind::DirectCall => "direct call",
        ReachabilityEdgeKind::TailCall => "tail call",
        ReachabilityEdgeKind::Drop => "drop",
        ReachabilityEdgeKind::FnPointerReify => "function-to-pointer conversion",
        ReachabilityEdgeKind::ClosureFnPointerReify => "closure-to-pointer conversion",
        ReachabilityEdgeKind::FnPointerCallTarget => "function-pointer call target",
        ReachabilityEdgeKind::DynObjectCast => "trait-object conversion",
        ReachabilityEdgeKind::VTableEntry => "dynamic-dispatch method",
        ReachabilityEdgeKind::DynDispatchVTableEntry => "dynamic call target",
        ReachabilityEdgeKind::MacroExpansion => "macro expansion",
        ReachabilityEdgeKind::ConstBody => "constant body",
        ReachabilityEdgeKind::Assert => "compiler check",
        ReachabilityEdgeKind::IndirectCall => "indirect call",
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "rustc extraction context is passed explicitly"
)]
fn collect_reachability_mode<'tcx>(
    tcx: TyCtxt<'tcx>,
    reachability: &mut ReachabilityIndex<'tcx>,
    roots: &[Instance<'tcx>],
    options: ReachabilityOptions,
    sources: &mut SourceTable,
    bodies: &mut BTreeMap<FunctionId, PendingBody>,
    effect_groups: &mut RawEffectGroupResolver,
    pass_registry: &mut EffectPassRegistry,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    let hooks = super::runtime_models::RuntimeModels;
    let Some(snapshot) = reachability.query_many(
        roots.iter().copied().map(ReachabilityRoot::from),
        &hooks,
        options,
    ) else {
        return Ok(());
    };
    let view = reachability.graph().view(&snapshot);

    for (root, reached_root) in roots.iter().zip(view.roots()) {
        if reached_root.expansion() != Some(ReachabilityNodeExpansion::Expanded)
            && hooks.model_call(tcx, *root).is_none()
        {
            return Err(AnalysisError::new(format!(
                "required body `{}` could not be expanded",
                canonical_namespace(tcx, root.def_id())
            )));
        }
    }
    if let Some(halt) = view.halt() {
        return Err(AnalysisError::new(reachability_halt_description(halt)));
    }

    let expanded_instances = view
        .nodes()
        .filter(|node| node.expansion() == Some(ReachabilityNodeExpansion::Expanded))
        .filter_map(reachability::ReachedNode::instance)
        .collect::<Vec<_>>();
    let mut mir_output = pass_registry.collect_mir_bodies(tcx, expanded_instances.iter().copied());

    let dispatch_bodies = consumer_dispatch_bodies(view);
    for node in view.nodes() {
        let Some(instance) = node.instance() else {
            continue;
        };
        let modeled = super::runtime_models::RuntimeModels
            .model_call(tcx, instance)
            .is_some();
        if node.expansion() != Some(ReachabilityNodeExpansion::Expanded) && !modeled {
            continue;
        }
        let function = body_id_for_instance(tcx, instance, &dispatch_bodies);
        ensure_instance_body(tcx, sources, bodies, instance, function, effects)?;
    }

    let resolved_dyn_calls = view
        .edges()
        .filter(|edge| {
            matches!(
                view.graph().edge_callable(edge.id()),
                Some(CallableEdgeInfo::DynDispatch { .. })
            )
        })
        .filter_map(|edge| edge.parent_edge().map(ReachedEdge::id))
        .collect::<HashSet<_>>();
    for reached in view.edges() {
        if resolved_dyn_calls.contains(&reached.id())
            && !snapshot.dyn_resolution_incomplete(reached.id())
        {
            continue;
        }
        if reached.kind() == ReachabilityEdgeKind::MacroExpansion {
            continue;
        }
        collect_edge(
            tcx,
            view.graph(),
            reached,
            &dispatch_bodies,
            sources,
            bodies,
            effect_groups,
            &mut mir_output,
            effects,
        )?;
    }
    if !mir_output.is_empty() {
        return Err(AnalysisError::new(
            "MIR effect pass emitted a seed that did not match a reached operation",
        ));
    }
    Ok(())
}

/// A resolved virtual call depends on receiver evidence in this query. Foreign
/// callers leading to it must also retain their references to the resolved body
/// when linked with facts from the defining crate.
fn consumer_dispatch_bodies<'tcx>(view: ReachabilityView<'_, 'tcx>) -> HashSet<Instance<'tcx>> {
    let mut pending = view
        .edges()
        .filter(|edge| edge.kind() == ReachabilityEdgeKind::DynDispatchVTableEntry)
        .filter_map(|edge| edge.origin().instance())
        .filter(|instance| !instance.def_id().is_local())
        .collect::<Vec<_>>();
    let mut contextual = HashSet::new();
    if pending.is_empty() {
        return contextual;
    }
    let mut callers = HashMap::<_, Vec<_>>::new();
    for edge in view.edges() {
        if let (Some(caller), Some(target)) = (edge.origin().instance(), edge.target().instance())
            && !caller.def_id().is_local()
            && !target.def_id().is_local()
        {
            callers.entry(target).or_default().push(caller);
        }
    }
    while let Some(instance) = pending.pop() {
        if contextual.insert(instance)
            && let Some(parents) = callers.remove(&instance)
        {
            pending.extend(parents);
        }
    }
    contextual
}

fn body_id_for_instance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    dispatch_bodies: &HashSet<Instance<'tcx>>,
) -> FunctionId {
    let def_id = instance.def_id();
    // Context-independent bodies share the defining artifact's identity. The
    // linker uses the consumer's copy as a fallback for missing dependency facts.
    if !dispatch_bodies.contains(&instance)
        && matches!(instance.def, InstanceKind::Item(_))
        && match tcx.def_kind(def_id) {
            DefKind::Fn | DefKind::AssocFn => {
                instance.args == GenericArgs::identity_for_item(tcx, def_id)
            }
            // Closure arguments include synthetic parameters for the call
            // signature and captures. Use the defining closure type, whose
            // parent parameters are still generic, rather than identity args
            // for those synthetic parameters. Concrete instantiations must
            // keep their exact identities.
            DefKind::Closure => defining_closure_args(tcx, def_id) == Some(instance.args),
            _ => false,
        }
    {
        FunctionId::generic(StableDefPathHash::from_def_id(tcx, def_id))
    } else {
        exact_instance_id(tcx, instance)
    }
}

/// Inspect the uninstantiated call so same-crate monomorphizations retain
/// the distinction between implementation-owned calls and supplied behavior.
fn callback_facts<'tcx>(
    tcx: TyCtxt<'tcx>,
    origin: Instance<'tcx>,
    edge: &ReachabilityEdge,
) -> (Option<CallbackBoundary>, Vec<CallableArgument>) {
    let Some(location) = edge.mir_location else {
        return (None, Vec::new());
    };
    let body = tcx.instance_mir(origin.def);
    let Some(block) = body.basic_blocks.iter().nth(location.basic_block) else {
        return (None, Vec::new());
    };
    if location.statement_index != block.statements.len() {
        return (None, Vec::new());
    }
    let mir::TerminatorKind::Call {
        func,
        args: operands,
        ..
    } = &block.terminator().kind
    else {
        return (None, Vec::new());
    };
    let callee = func.ty(&body.local_decls, tcx);
    let TyKind::FnDef(def, args) = *callee.kind() else {
        return (None, Vec::new());
    };
    let is_callable = tcx.is_fn_trait(tcx.parent(def));
    // A direct closure call targets the closure body. Its parameter indices refer
    // to the inherited generics, not the Fn* method's Self and argument tuple.
    if is_callable && let TyKind::Closure(_, closure_args) = args.type_at(0).peel_refs().kind() {
        return (
            None,
            callable_bindings(closure_args.as_closure().parent_args()),
        );
    }
    let mut bindings = callable_bindings(args.as_slice());
    for (index, operand) in operands.iter().enumerate() {
        let ty = operand.node.ty(&body.local_decls, tcx);
        if is_erased_callable(tcx, origin, ty)
            && let Some(source) = erased_origin(tcx, body, block, &operand.node)
        {
            bindings.push(CallableArgument {
                callee_parameter: CallableParameter::Value(
                    u32::try_from(index).expect("MIR argument index fits in u32"),
                ),
                origin: source,
            });
        }
    }
    if !is_callable {
        return (None, bindings);
    }
    let receiver = args.type_at(0);
    let uninstantiated = callable_inner(receiver);
    if !matches!(
        uninstantiated.kind(),
        TyKind::Param(_) | TyKind::Alias(..) | TyKind::Dynamic(..)
    ) {
        return (None, bindings);
    }
    let receiver = EarlyBinder::bind(receiver);
    let concrete = if origin.args.has_param() {
        receiver.instantiate(tcx, origin.args).skip_norm_wip()
    } else {
        origin.instantiate_mir_and_normalize_erasing_regions(
            tcx,
            ty::TypingEnv::fully_monomorphized(),
            receiver,
        )
    };
    let boundary = match *callable_inner(concrete).kind() {
        TyKind::Closure(def, _) => {
            CallbackBoundary::ClosureOwner(StableDefPathHash::from_def_id(tcx, tcx.parent(def)))
        }
        TyKind::FnDef(..) if let TyKind::Param(param) = uninstantiated.kind() => {
            CallbackBoundary::Parameter(CallableParameter::Generic(param.index))
        }
        TyKind::Dynamic(..) => {
            let receiver_origin = operands
                .first()
                .and_then(|op| erased_origin(tcx, body, block, &op.node));
            match receiver_origin {
                Some(CallableOrigin::Forwarded(parameter)) => {
                    CallbackBoundary::Parameter(parameter)
                }
                Some(CallableOrigin::Local) => return (None, bindings),
                None => CallbackBoundary::Unknown,
            }
        }
        _ => CallbackBoundary::Unknown,
    };
    (Some(boundary), bindings)
}

fn callable_inner(mut ty: ty::Ty<'_>) -> ty::Ty<'_> {
    while let Some(inner) = ty.builtin_deref(false) {
        ty = inner;
    }
    ty
}

fn is_erased_callable<'tcx>(tcx: TyCtxt<'tcx>, origin: Instance<'tcx>, ty: ty::Ty<'tcx>) -> bool {
    let mut inner = callable_inner(ty);
    if let TyKind::Param(param) = inner.kind() {
        inner = callable_inner(origin.args.type_at(param.index as usize));
    }
    matches!(inner.kind(), TyKind::Dynamic(predicates, _)
        if predicates.principal_def_id().is_some_and(|id| tcx.is_fn_trait(id)))
}

/// Follow only the operand being passed, stopping at the start of this block.
/// A coercion elsewhere in the body says nothing about this particular value.
fn erased_origin<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: &mir::Body<'tcx>,
    block: &mir::BasicBlockData<'tcx>,
    operand: &mir::Operand<'tcx>,
) -> Option<CallableOrigin> {
    let plain = |place: mir::Place<'tcx>| {
        place
            .projection
            .iter()
            .all(|p| matches!(p, mir::ProjectionElem::Deref))
    };
    let mut place = operand.place()?;
    for statement in block.statements.iter().rev() {
        let mir::StatementKind::Assign(assignment) = &statement.kind else {
            continue;
        };
        let (dest, value) = &**assignment;
        if dest.local != place.local {
            continue;
        }
        dest.as_local()?;
        if !plain(place) {
            return None;
        }
        place = match value {
            mir::Rvalue::Use(op) => op.place()?,
            mir::Rvalue::Ref(_, _, source) => *source,
            mir::Rvalue::Cast(
                mir::CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                source,
                _,
            ) => {
                // Erasing a concrete function item or closure selects that
                // callable here. Behavior captured by a closure keeps its own
                // boundary inside the closure body.
                let ty = source.ty(&body.local_decls, tcx);
                return matches!(
                    callable_inner(ty).kind(),
                    TyKind::FnDef(..) | TyKind::Closure(..)
                )
                .then_some(CallableOrigin::Local);
            }
            _ => return None,
        };
    }
    let index = place.local.as_usize().checked_sub(1)?;
    (index < body.arg_count && plain(place)).then(|| {
        CallableOrigin::Forwarded(CallableParameter::Value(
            u32::try_from(index).expect("MIR argument index fits in u32"),
        ))
    })
}

fn callable_bindings(args: &[ty::GenericArg<'_>]) -> Vec<CallableArgument> {
    args.iter()
        .enumerate()
        .filter_map(|(index, arg)| {
            let ty = arg.as_type()?;
            let origin = match callable_inner(ty).kind() {
                TyKind::FnDef(..) => CallableOrigin::Local,
                TyKind::Param(param) => {
                    CallableOrigin::Forwarded(CallableParameter::Generic(param.index))
                }
                _ => return None,
            };
            Some(CallableArgument {
                callee_parameter: CallableParameter::Generic(
                    u32::try_from(index).expect("rustc generic parameter indices fit in u32"),
                ),
                origin,
            })
        })
        .collect()
}

fn exact_instance_id<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> FunctionId {
    let definition = if let Some(owner) = drop_glue_owner(instance) {
        StableDefPathHash::from_def_id(tcx, owner).for_drop_glue()
    } else {
        StableDefPathHash::from_def_id(tcx, instance.def_id())
    };
    FunctionId::exact(definition, StableInstanceHash::from_instance(tcx, instance))
}

fn drop_glue_owner(instance: Instance<'_>) -> Option<DefId> {
    let InstanceKind::DropGlue(def_id, ty) = instance.def else {
        return None;
    };
    // Attribute named glue to the dropped type. Effects from any consumer
    // destructors still carry the provenance of the implementations reached.
    Some(match ty.map(rustc_middle::ty::Ty::kind) {
        Some(TyKind::Adt(def, _)) => def.did(),
        Some(
            TyKind::Closure(owner, _)
            | TyKind::Coroutine(owner, _)
            | TyKind::CoroutineClosure(owner, _),
        ) => *owner,
        _ => def_id,
    })
}

fn body_provenance(tcx: TyCtxt<'_>, def_id: DefId) -> FunctionFactProvenance {
    if def_id.is_local() {
        FunctionFactProvenance::DefiningArtifact
    } else {
        FunctionFactProvenance::ConsumerInstantiation {
            consumer_stable_crate_id: tcx.stable_crate_id(LOCAL_CRATE).as_u64(),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "edge extraction keeps shared call facts and selected domain facts synchronized"
)]
#[allow(
    clippy::too_many_arguments,
    reason = "rustc edge context is passed explicitly"
)]
fn collect_edge<'tcx>(
    tcx: TyCtxt<'tcx>,
    graph: &ReachabilityGraph<'tcx>,
    reached: ReachedEdge<'_, 'tcx>,
    dispatch_bodies: &HashSet<Instance<'tcx>>,
    sources: &mut SourceTable,
    bodies: &mut BTreeMap<FunctionId, PendingBody>,
    effect_groups: &mut RawEffectGroupResolver,
    mir_output: &mut RegisteredMirEffectPassOutput<'tcx>,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    let edge = reached.edge();
    let Some(call_kind) = call_edge_kind(reached) else {
        return Ok(());
    };
    let Some(origin) = graph.node_instance(edge.origin) else {
        return Err(AnalysisError::new(
            "reachability edge has no function-instance origin",
        ));
    };
    let origin_def_id = origin.def_id();
    let body_id = body_id_for_instance(tcx, origin, dispatch_bodies);
    ensure_instance_body(tcx, sources, bodies, origin, body_id, effects)?;

    let expanded_range = sources.range(tcx, edge.span)?;
    let macro_expansions = edge_macro_expansions(tcx, reached, sources)?;
    let source_range = sources
        .range(tcx, edge.span.source_callsite())?
        .or_else(|| expanded_range.clone());
    let callee_range = edge
        .callee_span
        .map(|span| sources.range(tcx, span))
        .transpose()?
        .flatten();
    let marker_anchor_ranges = source_override_anchor_ranges(
        tcx,
        origin_def_id.as_local(),
        edge.span,
        edge.callee_span,
        sources,
    )?;
    let mut target = call_target(tcx, graph, edge, dispatch_bodies, sources, effects)?;
    if edge.kind == ReachabilityEdgeKind::ModeledCall
        && let CallTargetFact::OpaqueBoundary {
            target,
            description,
        } = &mut target
    {
        // No synthetic interface obligation: unresolved execution remains coverage evidence.
        *target = None;
        *description = String::from("unresolved modeled invocation of submitted payload");
    }
    let groups = if edge.kind == ReachabilityEdgeKind::ModeledCall {
        // Separate invocation identity, shared source justification group.
        let api = effect_groups.group_for_call(origin.def_id(), edge.span, None)?;
        let mut modeled = effect_groups.group_for_structural_edge(origin.def_id(), edge.span)?;
        modeled.effect_group = api.effect_group;
        modeled.marker_scope_span = api.marker_scope_span;
        modeled.suppressed_by_compiler_context = api.suppressed_by_compiler_context;
        Ok(modeled)
    } else if is_reachability_call(edge.kind) {
        effect_groups.group_for_call(
            origin.def_id(),
            edge.span,
            reachability_call_identity(tcx, reached),
        )
    } else {
        effect_groups.group_for_structural_edge(origin.def_id(), edge.span)
    }
    .map_err(|error| edge_grouping_error(tcx, origin.def_id(), edge, &error))?;
    let declaration_callee = if call_kind == CallKindFact::DropInPlace {
        reached
            .target()
            .instance()
            .map(|instance| instance.def_id())
    } else {
        groups.declaration_callee
    };
    let declaration_target = declaration_call_target(tcx, declaration_callee, sources, effects)?;
    let key = edge_key(
        tcx,
        graph,
        edge,
        expanded_range.as_ref(),
        callee_range.as_ref(),
        &target,
    );

    let body = bodies
        .get_mut(&body_id)
        .expect("origin body was inserted before edge collection");
    let (callback_boundary, callable_arguments) = callback_facts(tcx, origin, edge);
    let call_index = insert_or_merge_call(
        body,
        key.clone(),
        CallFact {
            marker_anchor_ranges: marker_anchor_ranges.clone(),
            callback_boundary,
            callable_arguments,
            id: CallId::new(0),
            call_site: groups.call_site,
            kind: call_kind,
            invocation_effects: Vec::new(),
            suppressed_by_compiler_context: groups.suppressed_by_compiler_context,
            source_range: source_range.clone(),
            expanded_range: expanded_range.clone(),
            macro_expansions: macro_expansions.clone(),
            callee_range,
            indirect_kind: indirect_call_kind(graph, reached, call_kind),
            declaration_target,
            target,
        },
    )?;
    let call_target = body.calls[call_index].call.target.clone();
    let declaration_target = body.calls[call_index].call.declaration_target.clone();

    let mut detected_effects = Vec::new();
    for seed in mir_output.take(origin, edge.mir_location) {
        if seed.suppress_in_compiler_context && groups.suppressed_by_compiler_context {
            continue;
        }
        match seed.source {
            MirEffectSource::Operation => {
                let origin = seed
                    .origin_span
                    .map(|span| OriginRanges::new(tcx, origin_def_id.as_local(), span, sources))
                    .transpose()?;
                let (source_range, expanded_range, macro_expansions, marker_anchor_ranges) =
                    match &origin {
                        Some(origin) => (
                            origin.source_range.as_ref(),
                            origin.expanded_range.as_ref(),
                            origin.macro_expansions.as_slice(),
                            origin.marker_anchor_ranges.as_slice(),
                        ),
                        None => (
                            source_range.as_ref(),
                            expanded_range.as_ref(),
                            macro_expansions.as_slice(),
                            marker_anchor_ranges.as_slice(),
                        ),
                    };
                if let Some(effect_key) = collect_mir_effect(
                    seed.effect.clone(),
                    seed.kind,
                    body,
                    &key,
                    source_range,
                    expanded_range,
                    macro_expansions,
                    marker_anchor_ranges,
                ) {
                    detected_effects.push((effect_key, seed.effect));
                }
            }
            MirEffectSource::Invocation {
                requires_documented_obligation,
            } => {
                let fact = InvocationEffectFact {
                    effect: seed.effect,
                    kind: seed.kind,
                    effect_group: groups.effect_group,
                    requires_documented_obligation,
                };
                let effects = &mut body.calls[call_index].call.invocation_effects;
                if let Err(position) = effects.binary_search(&fact) {
                    effects.insert(position, fact);
                }
            }
        }
    }

    collect_edge_markers(
        tcx,
        graph,
        edge,
        groups.marker_scope_span,
        sources,
        body,
        &key,
        &detected_effects,
        declaration_target.as_ref(),
        &call_target,
        effects,
    )
}

fn declaration_call_target(
    tcx: TyCtxt<'_>,
    declaration_callee: Option<DefId>,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<Option<FunctionTargetFact>, AnalysisError> {
    declaration_callee
        .map(|def_id| function_target_for_def(tcx, def_id, sources, effects))
        .transpose()
}

fn reachability_call_identity(tcx: TyCtxt<'_>, reached: ReachedEdge<'_, '_>) -> Option<DefId> {
    let def_id = match reached.target().kind() {
        ReachabilityNodeKind::Instance(instance) => Some(instance.def_id()),
        ReachabilityNodeKind::IndirectCall { callee_ty } => match callee_ty.kind() {
            TyKind::FnDef(def_id, _) => Some(*def_id),
            _ => None,
        },
        ReachabilityNodeKind::CompilerAssert { .. }
        | ReachabilityNodeKind::DynObjectCast { .. }
        | ReachabilityNodeKind::MacroExpansion { .. } => None,
    }?;
    Some(tcx.trait_item_of(def_id).unwrap_or(def_id))
}

fn is_reachability_call(kind: ReachabilityEdgeKind) -> bool {
    matches!(
        kind,
        ReachabilityEdgeKind::DirectCall
            | ReachabilityEdgeKind::TailCall
            | ReachabilityEdgeKind::FnPointerCallTarget
            | ReachabilityEdgeKind::DynDispatchVTableEntry
            | ReachabilityEdgeKind::IndirectCall
    )
}

fn insert_or_merge_call(
    body: &mut PendingBody,
    key: String,
    call: CallFact,
) -> Result<usize, AnalysisError> {
    let Some(index) = body.calls.iter().position(|pending| pending.key == key) else {
        body.calls.push(PendingCall { key, call });
        return Ok(body.calls.len() - 1);
    };
    let existing = &mut body.calls[index].call;
    if existing.callback_boundary != call.callback_boundary
        || existing.callable_arguments != call.callable_arguments
        || existing.call_site != call.call_site
        || existing.source_range != call.source_range
        || existing.expanded_range != call.expanded_range
        || !same_macro_provenance(&existing.macro_expansions, &call.macro_expansions)
        || existing.suppressed_by_compiler_context != call.suppressed_by_compiler_context
        || existing.callee_range != call.callee_range
        || existing.marker_anchor_ranges != call.marker_anchor_ranges
        || existing.indirect_kind != call.indirect_kind
        || existing.kind != call.kind
        || existing.declaration_target != call.declaration_target
        || existing.target != call.target
    {
        return Err(AnalysisError::new(
            "one call edge resolved to inconsistent raw call facts",
        ));
    }
    Ok(index)
}

#[allow(
    clippy::unnecessary_wraps,
    clippy::too_many_arguments,
    reason = "the optional effect key preserves the shared collector interface"
)]
fn collect_mir_effect(
    effect: EffectKey,
    kind: EffectKind,
    body: &mut PendingBody,
    call_key: &str,
    source_range: Option<&SourceRangeFact>,
    expanded_range: Option<&SourceRangeFact>,
    macro_expansions: &[MacroExpansionFact],
    marker_anchor_ranges: &[SourceRangeFact],
) -> Option<String> {
    let effect_key = format!("effect:{}:{}:{call_key}", effect.as_str(), kind.as_str());
    if !body.effects.iter().any(|effect| effect.key == effect_key) {
        body.effects.push(PendingEffect {
            key: effect_key.clone(),
            effect: EffectFact {
                marker_anchor_ranges: marker_anchor_ranges.to_vec(),
                id: EffectId::new(0),
                effect,
                effect_group: None,
                source_range: source_range.cloned(),
                expanded_range: expanded_range.cloned(),
                macro_expansions: macro_expansions.to_vec(),
                kind,
            },
        });
    }
    Some(effect_key)
}

/// Source ranges of an effect relocated by its pass to `origin_span`, such
/// as the invocation of a macro that expands to it.
struct OriginRanges {
    source_range: Option<SourceRangeFact>,
    expanded_range: Option<SourceRangeFact>,
    macro_expansions: Vec<MacroExpansionFact>,
    marker_anchor_ranges: Vec<SourceRangeFact>,
}

impl OriginRanges {
    fn new(
        tcx: TyCtxt<'_>,
        owner: Option<LocalDefId>,
        span: Span,
        sources: &mut SourceTable,
    ) -> Result<Self, AnalysisError> {
        let expanded_range = sources.range(tcx, span)?;
        Ok(Self {
            source_range: sources
                .range(tcx, span.source_callsite())?
                .or_else(|| expanded_range.clone()),
            macro_expansions: span_macro_expansions(tcx, span, sources)?,
            marker_anchor_ranges: source_override_anchor_ranges(tcx, owner, span, None, sources)?,
            expanded_range,
        })
    }
}

fn source_override_anchor_ranges(
    tcx: TyCtxt<'_>,
    owner: Option<LocalDefId>,
    target: Span,
    callee: Option<Span>,
    sources: &mut SourceTable,
) -> Result<Vec<SourceRangeFact>, AnalysisError> {
    let mut ranges = Vec::new();
    for span in crate::source_markers::source_override_anchor_spans(tcx, owner, target, callee) {
        if let Some(range) = sources.range(tcx, span)? {
            push_unique(&mut ranges, range);
        }
    }
    Ok(ranges)
}

fn edge_macro_expansions(
    tcx: TyCtxt<'_>,
    reached: ReachedEdge<'_, '_>,
    sources: &mut SourceTable,
) -> Result<Vec<MacroExpansionFact>, AnalysisError> {
    let provenance_edge = reached.parent_edge().unwrap_or(reached);
    let mut source = provenance_edge.source();
    let mut frames = Vec::new();
    while let ReachabilityNodeKind::MacroExpansion { def_id } = source.kind() {
        let Some(predecessor) = source.predecessor_edge() else {
            return Err(AnalysisError::new(
                "macro-expansion node has no reached predecessor edge",
            ));
        };
        if predecessor.kind() != ReachabilityEdgeKind::MacroExpansion {
            return Err(AnalysisError::new(
                "macro-expansion node was reached by a non-expansion edge",
            ));
        }
        frames.push(MacroExpansionFact {
            macro_def: StableDefPathHash::from_def_id(tcx, *def_id),
            display_path: canonical_namespace(tcx, *def_id),
            source_range: sources.range(tcx, predecessor.span())?,
        });
        source = predecessor.source();
    }
    frames.reverse();
    Ok(frames)
}

fn span_macro_expansions(
    tcx: TyCtxt<'_>,
    span: Span,
    sources: &mut SourceTable,
) -> Result<Vec<MacroExpansionFact>, AnalysisError> {
    let mut raw_frames = span
        .macro_backtrace()
        .filter_map(|expansion| {
            expansion
                .macro_def_id
                .map(|def_id| (def_id, expansion.call_site))
        })
        .collect::<Vec<_>>();
    raw_frames.reverse();
    raw_frames.dedup_by(|left, right| left.0 == right.0 && left.1.source_equal(right.1));
    raw_frames
        .into_iter()
        .map(|(def_id, call_site)| {
            Ok(MacroExpansionFact {
                macro_def: StableDefPathHash::from_def_id(tcx, def_id),
                display_path: canonical_namespace(tcx, def_id),
                source_range: sources.range(tcx, call_site)?,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn collect_edge_markers(
    tcx: TyCtxt<'_>,
    graph: &ReachabilityGraph<'_>,
    edge: &ReachabilityEdge,
    marker_scope_span: Option<Span>,
    sources: &mut SourceTable,
    body: &mut PendingBody,
    call_key: &str,
    detected_effects: &[(String, EffectKey)],
    declaration_target: Option<&FunctionTargetFact>,
    call_target: &CallTargetFact,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    let competing = effects
        .iter()
        .map(|effect| effect.justification)
        .collect::<Vec<_>>();
    for (probing, applicable_probing) in probing_modes() {
        for effect in effects {
            let (target, requirements) = detected_effects
                .iter()
                .find(|(_, detected)| detected == &effect.key)
                .map_or_else(
                    || {
                        (
                            PendingMarkerTarget::Call(call_key.to_owned()),
                            effect_requirements(declaration_target, call_target, &effect.key),
                        )
                    },
                    |(effect_key, _)| (PendingMarkerTarget::Effect(effect_key.clone()), Vec::new()),
                );
            let fallback_scope = effect
                .uses_enclosing_scope_marker
                .then_some(marker_scope_span)
                .flatten();
            record_effect_marker_probe(
                tcx,
                sources,
                body,
                AnnotationFactKind::new(effect.key.clone(), AnnotationRole::Justification),
                target,
                effect_edge_marker_block(
                    tcx,
                    graph,
                    edge,
                    fallback_scope,
                    effect.justification,
                    &competing,
                    probing,
                ),
                applicable_probing,
                requirements,
            )?;
        }
    }
    Ok(())
}

fn edge_grouping_error(
    tcx: TyCtxt<'_>,
    origin: DefId,
    edge: &ReachabilityEdge,
    error: &AnalysisError,
) -> AnalysisError {
    let source_map = tcx.sess.source_map();
    let location = source_map.span_to_diagnostic_string(edge.span);
    let callee_location = edge.callee_span.map_or_else(String::new, |span| {
        format!(", callee at {}", source_map.span_to_diagnostic_string(span))
    });
    AnalysisError::new(format!(
        "failed to associate the {} in `{}` at {location}{callee_location} with its source-level effect scope: {error}",
        reachability_edge_description(edge.kind),
        canonical_namespace(tcx, origin),
    ))
}

fn compiler_assert_description(
    message: &rustc_middle::mir::AssertMessage<'_>,
    locals: &[reachability::CompilerAssertLocal],
) -> String {
    // The semantic assertion subtype is stored separately. This session-rendered
    // text identifies the corresponding opaque target, and cache loading requires
    // the rustc version that produced it.
    if locals.is_empty() {
        format!("{message:?}")
    } else {
        format!("{message:?} with locals {locals:?}")
    }
}

fn edge_key<'tcx>(
    tcx: TyCtxt<'tcx>,
    graph: &ReachabilityGraph<'tcx>,
    edge: &ReachabilityEdge,
    expanded_range: Option<&SourceRangeFact>,
    callee_range: Option<&SourceRangeFact>,
    target: &CallTargetFact,
) -> String {
    let origin = graph
        .node_instance(edge.origin)
        .map(|instance| StableInstanceHash::from_instance(tcx, instance).to_string())
        .unwrap_or_default();
    // Calls with the same span and target can bind different callback parameters.
    format!(
        "{origin}|{:?}|{expanded_range:?}|{callee_range:?}|{target:?}|{:?}|{:?}",
        edge.kind,
        edge.span.ctxt(),
        edge.mir_location
    )
}

fn indirect_call_kind<'view, 'tcx>(
    graph: &'view ReachabilityGraph<'tcx>,
    reached: ReachedEdge<'view, 'tcx>,
    call_kind: CallKindFact,
) -> Option<IndirectCallKindFact> {
    if !matches!(
        call_kind,
        CallKindFact::IndirectCall | CallKindFact::ModeledCall
    ) {
        return None;
    }
    match graph.edge_callable(reached.id()) {
        Some(CallableEdgeInfo::FnPointer { .. }) => Some(IndirectCallKindFact::FunctionPointer),
        Some(CallableEdgeInfo::DynDispatch { .. }) => Some(IndirectCallKindFact::DynamicDispatch),
        None => None,
    }
}

fn call_edge_kind(reached: ReachedEdge<'_, '_>) -> Option<CallKindFact> {
    if reached.kind() == ReachabilityEdgeKind::ModeledCall {
        return Some(CallKindFact::ModeledCall);
    }
    if matches!(
        reached.kind(),
        ReachabilityEdgeKind::DirectCall | ReachabilityEdgeKind::TailCall
    ) && reached
        .target()
        .instance()
        .is_some_and(|instance| matches!(instance.def, InstanceKind::DropGlue(..)))
    {
        return Some(CallKindFact::DropInPlace);
    }
    if matches!(
        reached.target().kind(),
        ReachabilityNodeKind::Instance(Instance {
            def: InstanceKind::Virtual(..),
            ..
        })
    ) {
        return Some(CallKindFact::IndirectCall);
    }
    match reached.kind() {
        ReachabilityEdgeKind::ModeledCall => Some(CallKindFact::ModeledCall),
        ReachabilityEdgeKind::DirectCall => Some(CallKindFact::DirectCall),
        ReachabilityEdgeKind::TailCall => Some(CallKindFact::TailCall),
        ReachabilityEdgeKind::Drop => Some(CallKindFact::Drop),
        ReachabilityEdgeKind::ConstBody => Some(CallKindFact::ConstBody),
        ReachabilityEdgeKind::Assert => Some(CallKindFact::Assert),
        ReachabilityEdgeKind::IndirectCall | ReachabilityEdgeKind::DynDispatchVTableEntry => {
            Some(CallKindFact::IndirectCall)
        }
        ReachabilityEdgeKind::FnPointerReify
        | ReachabilityEdgeKind::ClosureFnPointerReify
        | ReachabilityEdgeKind::FnPointerCallTarget
        | ReachabilityEdgeKind::DynObjectCast
        | ReachabilityEdgeKind::VTableEntry
        | ReachabilityEdgeKind::MacroExpansion => None,
    }
}

fn call_target<'tcx>(
    tcx: TyCtxt<'tcx>,
    graph: &ReachabilityGraph<'tcx>,
    edge: &ReachabilityEdge,
    dispatch_bodies: &HashSet<Instance<'tcx>>,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<CallTargetFact, AnalysisError> {
    match &graph.node(edge.target).kind {
        ReachabilityNodeKind::Instance(instance) => {
            if matches!(instance.def, InstanceKind::Virtual(..)) {
                Ok(CallTargetFact::OpaqueBoundary {
                    description: format!("virtual dispatch {instance:?}"),
                    target: Some(function_target_for_def(
                        tcx,
                        instance.def_id(),
                        sources,
                        effects,
                    )?),
                })
            } else {
                Ok(CallTargetFact::Function(function_target_for_instance(
                    tcx,
                    *instance,
                    body_id_for_instance(tcx, *instance, dispatch_bodies),
                    sources,
                    effects,
                )?))
            }
        }
        ReachabilityNodeKind::CompilerAssert {
            message, locals, ..
        } => Ok(CallTargetFact::OpaqueBoundary {
            description: format!(
                "compiler assertion {}",
                compiler_assert_description(message, locals)
            ),
            target: None,
        }),
        ReachabilityNodeKind::MacroExpansion { def_id } => Ok(CallTargetFact::OpaqueBoundary {
            description: format!("macro expansion {}", canonical_namespace(tcx, *def_id)),
            target: Some(function_target_for_def(tcx, *def_id, sources, effects)?),
        }),
        ReachabilityNodeKind::IndirectCall { callee_ty }
            if edge.kind == ReachabilityEdgeKind::Drop =>
        {
            Ok(CallTargetFact::OpaqueBoundary {
                description: format!("unresolved drop of {callee_ty:?}"),
                target: None,
            })
        }
        ReachabilityNodeKind::IndirectCall { callee_ty } => {
            let target = indirect_target_def_id(*callee_ty)
                .map(|def_id| function_target_for_def(tcx, def_id, sources, effects));
            Ok(CallTargetFact::OpaqueBoundary {
                description: format!("indirect call {callee_ty:?}"),
                target: target.transpose()?,
            })
        }
        ReachabilityNodeKind::DynObjectCast {
            source_ty,
            target_ty,
        } => {
            let target = match target_ty.kind() {
                TyKind::Dynamic(predicates, _) => predicates
                    .principal_def_id()
                    .map(|def_id| function_target_for_def(tcx, def_id, sources, effects))
                    .transpose()?,
                _ => None,
            };
            Ok(CallTargetFact::OpaqueBoundary {
                description: format!("dynamic object cast {source_ty:?} as {target_ty:?}"),
                target,
            })
        }
    }
}

fn indirect_target_def_id(callee_ty: rustc_middle::ty::Ty<'_>) -> Option<DefId> {
    match *callee_ty.kind() {
        TyKind::FnDef(def_id, _) => Some(def_id),
        TyKind::Dynamic(predicates, _) => predicates.principal_def_id(),
        _ => None,
    }
}

fn function_target_for_instance<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    function: FunctionId,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<FunctionTargetFact, AnalysisError> {
    let def_id = instance.def_id();
    if let Some(owner) = drop_glue_owner(instance) {
        return Ok(FunctionTargetFact {
            function,
            display_path: canonical_namespace(tcx, def_id),
            attributes: drop_glue_attributes(tcx, owner),
            contracts: FunctionContractsFact::default(),
        });
    }
    Ok(FunctionTargetFact {
        function,
        display_path: canonical_namespace(tcx, def_id),
        attributes: function_attributes(tcx, def_id),
        contracts: function_contracts(tcx, def_id, sources, effects)?,
    })
}

fn function_target_for_def(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<FunctionTargetFact, AnalysisError> {
    Ok(FunctionTargetFact {
        function: FunctionId::generic(StableDefPathHash::from_def_id(tcx, def_id)),
        display_path: canonical_namespace(tcx, def_id),
        attributes: function_attributes(tcx, def_id),
        contracts: function_contracts(tcx, def_id, sources, effects)?,
    })
}

fn contract_declaration_for_def(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<Option<FunctionTargetFact>, AnalysisError> {
    tcx.trait_item_of(def_id)
        .filter(|declaration| *declaration != def_id)
        // Drop::drop documents what happens if the implementation panics.
        // The compiler's destructor invocation has no inherited precondition.
        .filter(|declaration| {
            !tcx.lang_items()
                .drop_trait()
                .is_some_and(|drop_trait| tcx.trait_of_assoc(*declaration) == Some(drop_trait))
        })
        .map(|declaration| function_target_for_def(tcx, declaration, sources, effects))
        .transpose()
}

fn drop_glue_attributes(tcx: TyCtxt<'_>, def_id: DefId) -> FunctionAttributesFact {
    FunctionAttributesFact {
        is_unsafe: false,
        is_exported: false,
        has_rust_body: true,
        is_foreign: false,
        namespace_candidates: vec![tcx.crate_name(def_id.krate).to_string()],
    }
}

fn function_attributes(tcx: TyCtxt<'_>, def_id: DefId) -> FunctionAttributesFact {
    let is_foreign = tcx.is_foreign_item(def_id);
    let def_kind = tcx.def_kind(def_id);
    let has_rust_body = !is_foreign
        && match def_kind {
            DefKind::Fn | DefKind::Closure | DefKind::SyntheticCoroutineBody => true,
            DefKind::AssocFn => match tcx.associated_item(def_id).container {
                AssocContainer::InherentImpl | AssocContainer::TraitImpl(_) => true,
                AssocContainer::Trait => tcx.associated_item(def_id).defaultness(tcx).has_value(),
            },
            _ => false,
        };
    // Nested closure and coroutine bodies do not have standalone visibility
    // metadata. Their enclosing item determines whether callers can reach
    // them, and only functions/associated functions can be report roots.
    let is_exported = matches!(def_kind, DefKind::Fn | DefKind::AssocFn)
        && def_id.as_local().map_or_else(
            || tcx.visibility(def_id).is_public(),
            |local| tcx.effective_visibilities(()).is_exported(local),
        );
    FunctionAttributesFact {
        is_unsafe: function_is_unsafe(tcx, def_id),
        is_exported,
        has_rust_body,
        is_foreign,
        namespace_candidates: namespace_candidates(tcx, def_id),
    }
}

fn function_is_unsafe(tcx: TyCtxt<'_>, def_id: DefId) -> bool {
    matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
        && tcx
            .fn_sig(def_id)
            .instantiate_identity()
            .skip_binder()
            .safety()
            .is_unsafe()
}

fn function_contracts(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    sources: &mut SourceTable,
    effects: &[EffectMetadata],
) -> Result<FunctionContractsFact, AnalysisError> {
    // Async function contracts describe execution of the future, not its
    // construction. Attach them to the generated polling body.
    let def_id = if matches!(tcx.def_kind(def_id), DefKind::Closure)
        && matches!(
            tcx.type_of(def_id)
                .instantiate_identity()
                .skip_normalization()
                .kind(),
            TyKind::Coroutine(..)
        )
        && matches!(
            tcx.def_kind(tcx.parent(def_id)),
            DefKind::Fn | DefKind::AssocFn
        )
        && tcx.asyncness(tcx.parent(def_id)).is_async()
    {
        tcx.parent(def_id)
    } else {
        if !matches!(tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn)
            || tcx.asyncness(def_id).is_async()
        {
            return Ok(FunctionContractsFact::default());
        }
        def_id
    };
    let mut contracts = Vec::new();
    for effect in effects {
        if let Some(contract) = raw_contract(
            tcx,
            def_id,
            contract_doc_summary_from_attrs(tcx, def_id, effect.obligation),
            sources,
        )? {
            contracts.push(EffectContractFact {
                effect: effect.key.clone(),
                contract,
            });
        }
    }
    Ok(FunctionContractsFact { effects: contracts })
}

fn raw_contract(
    tcx: TyCtxt<'_>,
    def_id: DefId,
    summary: ContractDocSummary,
    sources: &mut SourceTable,
) -> Result<Option<ContractFact>, AnalysisError> {
    if !summary.has_docs {
        return Ok(None);
    }
    Ok(Some(ContractFact {
        source_range: sources.range(tcx, tcx.def_span(def_id))?,
        requirements: contract_requirements(tcx, summary.requirements, sources)?,
    }))
}

fn contract_requirements(
    tcx: TyCtxt<'_>,
    requirements: Vec<crate::contracts::ContractRequirement>,
    sources: &mut SourceTable,
) -> Result<Vec<ContractRequirementFact>, AnalysisError> {
    requirements
        .into_iter()
        .map(|requirement| {
            Ok(ContractRequirementFact {
                name: requirement.name,
                condition: requirement.condition,
                structural_path: requirement.path,
                source_range: sources.range(tcx, requirement.span)?,
            })
        })
        .collect()
}

fn callable_adapter<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) -> Option<CallableAdapter> {
    if matches!(instance.def, InstanceKind::FnPtrShim(..)) {
        return Some(CallableAdapter::FunctionPointerShim);
    }
    let InstanceKind::Item(def) = instance.def else {
        return None;
    };
    let implementation = tcx.trait_impl_of_assoc(def)?;
    if !tcx.is_fn_trait(tcx.impl_trait_ref(implementation).skip_binder().def_id) {
        return None;
    }
    // Only the standard blanket implementations forward their receiver.
    // A user implementation for &MyType or Box<MyType> may run arbitrary code.
    let receiver = tcx
        .type_of(implementation)
        .instantiate_identity()
        .skip_normalization();
    let pointee = receiver.builtin_deref(false)?;
    matches!(pointee.kind(), TyKind::Param(_)).then_some(CallableAdapter::Receiver)
}

fn ensure_instance_body<'tcx>(
    tcx: TyCtxt<'tcx>,
    sources: &mut SourceTable,
    bodies: &mut BTreeMap<FunctionId, PendingBody>,
    instance: Instance<'tcx>,
    function: FunctionId,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    let def_id = instance.def_id();
    // The documented drop_in_place API and the compiler's generated body
    // share a DefId. The API contract belongs on explicit call targets.
    let drop_owner = drop_glue_owner(instance);
    let body_effects = if drop_owner.is_some() { &[] } else { effects };
    let new_drop_attributes = drop_owner
        .filter(|_| !bodies.contains_key(&function))
        .map(|owner| drop_glue_attributes(tcx, owner));
    ensure_body(
        tcx,
        sources,
        bodies,
        function,
        def_id,
        body_provenance(tcx, drop_owner.unwrap_or(def_id)),
        callable_adapter(tcx, instance),
        body_effects,
    )?;
    if let Some(attributes) = new_drop_attributes {
        bodies
            .get_mut(&function)
            .expect("drop glue body")
            .attributes = attributes;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "body identity, ownership, and effects are independent inputs"
)]
fn ensure_body(
    tcx: TyCtxt<'_>,
    sources: &mut SourceTable,
    bodies: &mut BTreeMap<FunctionId, PendingBody>,
    function: FunctionId,
    def_id: DefId,
    provenance: FunctionFactProvenance,
    callable_adapter: Option<CallableAdapter>,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    if let Some(body) = bodies.get(&function) {
        return if body.provenance == provenance && body.callable_adapter == callable_adapter {
            Ok(())
        } else {
            Err(AnalysisError::new(format!(
                "function `{}` was extracted with conflicting provenance",
                canonical_namespace(tcx, def_id)
            )))
        };
    }
    let contracts = function_contracts(tcx, def_id, sources, effects)?;
    let contract_declaration = contract_declaration_for_def(tcx, def_id, sources, effects)?;
    let mut attributes = function_attributes(tcx, def_id);
    // `ensure_body` is used only for required HIR bodies and expanded rustc
    // instances. That proves this facts entry has a body even when its defining
    // `DefId` is an abstract callable trait method backed by a compiler-
    // generated shim (for example `FnOnce::call_once`).
    attributes.has_rust_body = true;
    let mut body = PendingBody {
        function,
        provenance,
        callable_adapter,
        display_path: canonical_namespace(tcx, def_id),
        attributes,
        contract_declaration,
        source_range: sources.range(tcx, tcx.def_span(def_id))?,
        calls: Vec::new(),
        effects: Vec::new(),
        markers: Vec::new(),
        unverified_marker_probes: Vec::new(),
    };
    for effect_contract in contracts.effects {
        body.push_contract_marker(
            AnnotationFactKind::new(effect_contract.effect, AnnotationRole::Contract),
            effect_contract.contract,
        );
    }
    bodies.insert(function, body);
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct RawEffectGroupSite {
    span: Span,
    group: usize,
}

#[derive(Debug, Clone, Copy)]
struct RawCallSite {
    callee: Option<DefId>,
    declaration_callee: Option<DefId>,
    effect_group: usize,
    call_site: usize,
    suppressed_by_compiler_context: bool,
}

#[derive(Debug, Clone, Copy)]
struct RawStandaloneSite {
    effect_group: usize,
    call_site: usize,
}

#[derive(Debug, Clone, Copy)]
enum StandaloneSiteKind {
    Call,
    StructuralEdge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedCallFacts {
    effect_group: EffectGroupId,
    call_site: CallSiteId,
    suppressed_by_compiler_context: bool,
    declaration_callee: Option<DefId>,
    marker_scope_span: Option<Span>,
}

/// Replays source grouping reported by the registered effect passes.
///
/// Operations and calls inside one lexical effect scope share that scope's
/// group. A reachability-only callable edge inside a scope inherits the
/// innermost containing group. Edges with no reported scope receive one stable
/// standalone group per source site.
struct RawEffectGroupResolver {
    calls_by_span: HashMap<(DefId, Span), Vec<RawCallSite>>,
    scopes_by_owner: HashMap<DefId, Vec<RawEffectGroupSite>>,
    standalone_calls: HashMap<(DefId, Span), RawStandaloneSite>,
    standalone_structural_edges: HashMap<(DefId, Span), RawStandaloneSite>,
    next_group: Option<usize>,
    next_call_site: Option<usize>,
}

trait HirEffectSeedInput {
    fn effect_groups(&self) -> impl Iterator<Item = &HirEffectGroupSeed>;
    fn call_seeds(&self) -> impl Iterator<Item = &HirCallSeed>;
    fn operations(&self) -> impl Iterator<Item = &HirEffectSeed>;
}

impl HirEffectSeedInput for RegisteredHirEffectPassOutput {
    fn effect_groups(&self) -> impl Iterator<Item = &HirEffectGroupSeed> {
        self.auxiliary.groups.iter()
    }

    fn call_seeds(&self) -> impl Iterator<Item = &HirCallSeed> {
        self.auxiliary.calls.iter()
    }

    fn operations(&self) -> impl Iterator<Item = &HirEffectSeed> {
        self.seeds.iter().map(|seed| &seed.seed)
    }
}

#[cfg(test)]
impl HirEffectSeedInput for crate::effects::visit::HirEffectPassOutput {
    fn effect_groups(&self) -> impl Iterator<Item = &HirEffectGroupSeed> {
        self.auxiliary.groups.iter()
    }

    fn call_seeds(&self) -> impl Iterator<Item = &HirCallSeed> {
        self.auxiliary.calls.iter()
    }

    fn operations(&self) -> impl Iterator<Item = &HirEffectSeed> {
        self.seeds.iter()
    }
}

impl RawEffectGroupResolver {
    fn new(output: &impl HirEffectSeedInput) -> Self {
        let mut calls_by_span = HashMap::<(DefId, Span), Vec<RawCallSite>>::new();
        for fact in output.call_seeds() {
            calls_by_span
                .entry((fact.owner, fact.span))
                .or_default()
                .push(RawCallSite {
                    callee: fact.callee,
                    declaration_callee: fact.declaration_callee,
                    effect_group: fact.effect_group.id,
                    call_site: fact.call_site,
                    suppressed_by_compiler_context: fact.suppressed_by_compiler_context,
                });
        }
        let mut scopes_by_owner = HashMap::<DefId, Vec<RawEffectGroupSite>>::new();
        for fact in output.effect_groups() {
            scopes_by_owner
                .entry(fact.owner)
                .or_default()
                .push(RawEffectGroupSite {
                    span: fact.effect_group.span,
                    group: fact.effect_group.id,
                });
        }
        let next_group = output
            .effect_groups()
            .map(|fact| fact.effect_group.id)
            .chain(output.call_seeds().map(|seed| seed.effect_group.id))
            .chain(
                output
                    .operations()
                    .filter_map(|seed| seed.effect_group.map(|group| group.id)),
            )
            .max()
            .map_or(Some(0), |group| group.checked_add(1));
        let next_call_site = output
            .call_seeds()
            .map(|seed| seed.call_site)
            .max()
            .map_or(Some(0), |site| site.checked_add(1));
        Self {
            calls_by_span,
            scopes_by_owner,
            standalone_calls: HashMap::new(),
            standalone_structural_edges: HashMap::new(),
            next_group,
            next_call_site,
        }
    }

    fn group_for_call(
        &mut self,
        owner: DefId,
        span: Span,
        callee: Option<DefId>,
    ) -> Result<ResolvedCallFacts, AnalysisError> {
        // Preserve macro-instance identity before falling back to
        // source-callsite containment. Multiple expansions may normalize to
        // the same byte range while still representing distinct unsafe
        // scopes and therefore distinct proof obligations.
        let exact_calls = self
            .calls_by_span
            .get(&(owner, span))
            .map_or(&[][..], Vec::as_slice);
        if let Some(site) =
            unique_raw_call_groups(exact_calls.iter().filter(|site| site.callee == callee))
        {
            return resolved_call_facts(
                site.effect_group,
                site.call_site,
                site.suppressed_by_compiler_context,
                site.declaration_callee,
                self.marker_scope_span(owner, site.effect_group),
            );
        }
        if let Some(site) = unique_raw_call_groups(
            exact_calls
                .iter()
                .filter(|site| callee.is_none() || site.callee.is_none()),
        ) {
            return resolved_call_facts(
                site.effect_group,
                site.call_site,
                site.suppressed_by_compiler_context,
                site.declaration_callee,
                self.marker_scope_span(owner, site.effect_group),
            );
        }
        // Desugared calls can share a span without a corresponding unique
        // THIR call expression. When no candidate identity is unique, keep a
        // conservative standalone site instead of borrowing an unrelated
        // user or compiler-provided unsafe context.
        self.group_for_standalone_site(owner, span, StandaloneSiteKind::Call)
    }

    fn group_for_structural_edge(
        &mut self,
        owner: DefId,
        span: Span,
    ) -> Result<ResolvedCallFacts, AnalysisError> {
        self.group_for_standalone_site(owner, span, StandaloneSiteKind::StructuralEdge)
    }

    fn group_for_standalone_site(
        &mut self,
        owner: DefId,
        span: Span,
        kind: StandaloneSiteKind,
    ) -> Result<ResolvedCallFacts, AnalysisError> {
        let existing = match kind {
            StandaloneSiteKind::Call => &self.standalone_calls,
            StandaloneSiteKind::StructuralEdge => &self.standalone_structural_edges,
        }
        .get(&(owner, span));
        if let Some(site) = existing {
            return resolved_call_facts(
                site.effect_group,
                site.call_site,
                false,
                None,
                self.marker_scope_span(owner, site.effect_group),
            );
        }
        let effect_group =
            if let Some(group) = containing_scope_group(&self.scopes_by_owner, owner, span) {
                group
            } else {
                let group = self.next_group.ok_or_else(|| {
                    AnalysisError::new("too many raw effect groups in one artifact")
                })?;
                self.next_group = group.checked_add(1);
                group
            };
        let call_site = self
            .next_call_site
            .ok_or_else(|| AnalysisError::new("too many raw call sites in one artifact"))?;
        self.next_call_site = call_site.checked_add(1);
        let site = RawStandaloneSite {
            effect_group,
            call_site,
        };
        match kind {
            StandaloneSiteKind::Call => {
                self.standalone_calls.insert((owner, span), site);
            }
            StandaloneSiteKind::StructuralEdge => {
                self.standalone_structural_edges.insert((owner, span), site);
            }
        }
        resolved_call_facts(
            effect_group,
            call_site,
            false,
            None,
            self.marker_scope_span(owner, effect_group),
        )
    }

    fn marker_scope_span(&self, owner: DefId, group: usize) -> Option<Span> {
        let mut matches = self
            .scopes_by_owner
            .get(&owner)
            .into_iter()
            .flatten()
            .filter(|site| site.group == group)
            .map(|site| site.span);
        let first = matches.next()?;
        matches
            .all(|span| span.source_equal(first))
            .then_some(first)
    }
}

#[derive(Debug, Clone, Copy)]
struct RawCallConsensus {
    effect_group: usize,
    call_site: usize,
    suppressed_by_compiler_context: bool,
    declaration_callee: Option<DefId>,
}

fn unique_raw_call_groups<'a>(
    mut calls: impl Iterator<Item = &'a RawCallSite>,
) -> Option<RawCallConsensus> {
    let first = *calls.next()?;
    let mut declaration_callee = first.declaration_callee;
    for candidate in calls {
        if candidate.effect_group != first.effect_group
            || candidate.call_site != first.call_site
            || candidate.suppressed_by_compiler_context != first.suppressed_by_compiler_context
        {
            return None;
        }
        if candidate.declaration_callee != declaration_callee {
            declaration_callee = None;
        }
    }
    Some(RawCallConsensus {
        effect_group: first.effect_group,
        call_site: first.call_site,
        suppressed_by_compiler_context: first.suppressed_by_compiler_context,
        declaration_callee,
    })
}

fn containing_scope_group(
    scopes_by_owner: &HashMap<DefId, Vec<RawEffectGroupSite>>,
    owner: DefId,
    span: Span,
) -> Option<usize> {
    let scopes = scopes_by_owner.get(&owner).map_or(&[][..], Vec::as_slice);
    let exact = innermost_scope_group(
        scopes.iter().filter(|site| {
            !site.span.is_dummy()
                && !span.is_dummy()
                && site.span.ctxt() == span.ctxt()
                && site.span.lo() <= span.lo()
                && span.hi() <= site.span.hi()
        }),
        false,
    );
    match exact {
        InnermostScopeGroup::Unique(group) => Some(group),
        InnermostScopeGroup::Ambiguous => None,
        InnermostScopeGroup::Absent => match innermost_scope_group(
            scopes
                .iter()
                .filter(|site| crate::source_markers::span_contains(site.span, span)),
            true,
        ) {
            InnermostScopeGroup::Unique(group) => Some(group),
            InnermostScopeGroup::Absent | InnermostScopeGroup::Ambiguous => None,
        },
    }
}

enum InnermostScopeGroup {
    Absent,
    Unique(usize),
    Ambiguous,
}

fn innermost_scope_group<'a>(
    scopes: impl Iterator<Item = &'a RawEffectGroupSite>,
    source_callsite: bool,
) -> InnermostScopeGroup {
    let mut selected = None;
    let mut ambiguous = false;
    for site in scopes {
        let span = if source_callsite {
            site.span.source_callsite()
        } else {
            site.span
        };
        let length = span.hi().to_u32().saturating_sub(span.lo().to_u32());
        match selected {
            None => {
                selected = Some((length, site.group));
            }
            Some((current_length, _)) if length < current_length => {
                selected = Some((length, site.group));
                ambiguous = false;
            }
            Some((current_length, group)) if length == current_length && group != site.group => {
                ambiguous = true;
            }
            Some(_) => {}
        }
    }
    match selected {
        None => InnermostScopeGroup::Absent,
        Some(_) if ambiguous => InnermostScopeGroup::Ambiguous,
        Some((_, group)) => InnermostScopeGroup::Unique(group),
    }
}

fn resolved_call_facts(
    effect_group: usize,
    call_site: usize,
    suppressed_by_compiler_context: bool,
    declaration_callee: Option<DefId>,
    marker_scope_span: Option<Span>,
) -> Result<ResolvedCallFacts, AnalysisError> {
    Ok(ResolvedCallFacts {
        effect_group: raw_effect_group_id(effect_group)?,
        call_site: u32::try_from(call_site)
            .map(CallSiteId::new)
            .map_err(|_| AnalysisError::new("too many raw call sites in one artifact"))?,
        suppressed_by_compiler_context,
        declaration_callee,
        marker_scope_span,
    })
}

fn raw_effect_group_id(group: usize) -> Result<EffectGroupId, AnalysisError> {
    u32::try_from(group)
        .map(EffectGroupId::new)
        .map_err(|_| AnalysisError::new("too many raw effect groups in one artifact"))
}

fn attach_source_operations(
    tcx: TyCtxt<'_>,
    facts: Vec<RegisteredHirEffectSeed>,
    sources: &mut SourceTable,
    bodies: &mut BTreeMap<FunctionId, PendingBody>,
    effects: &[EffectMetadata],
) -> Result<(), AnalysisError> {
    for (ordinal, registered) in facts.into_iter().enumerate() {
        let fact = registered.seed;
        let Some(local) = fact.owner.as_local() else {
            return Err(AnalysisError::new(
                "source-level effect operation is not owned by the local artifact",
            ));
        };
        let definition = StableDefPathHash::from_def_id(tcx, fact.owner);
        let mut body_ids = bodies
            .keys()
            .copied()
            .filter(|function| function.def_path_hash == definition)
            .collect::<Vec<_>>();
        if body_ids.is_empty() {
            let function = FunctionId::generic(definition);
            ensure_body(
                tcx,
                sources,
                bodies,
                function,
                local.to_def_id(),
                FunctionFactProvenance::DefiningArtifact,
                None,
                effects,
            )?;
            body_ids.push(function);
        }

        let expanded_range = sources.range(tcx, fact.span)?;
        let macro_expansions = span_macro_expansions(tcx, fact.span, sources)?;
        let source_range = sources
            .range(tcx, fact.span.source_callsite())?
            .or_else(|| expanded_range.clone());
        let marker_anchor_ranges =
            source_override_anchor_ranges(tcx, Some(local), fact.span, None, sources)?;
        for body_id in body_ids {
            let key = format!(
                "effect:{}:{ordinal}:{}:{source_range:?}:{:?}",
                registered.effect.as_str(),
                fact.kind.as_str(),
                fact.effect_group.map(|group| group.id),
            );
            let body = bodies
                .get_mut(&body_id)
                .expect("unsafe-operation body was inserted");
            body.effects.push(PendingEffect {
                key: key.clone(),
                effect: EffectFact {
                    marker_anchor_ranges: marker_anchor_ranges.clone(),
                    id: EffectId::new(0),
                    effect: registered.effect.clone(),
                    effect_group: fact
                        .effect_group
                        .map(|group| raw_effect_group_id(group.id))
                        .transpose()?,
                    source_range: source_range.clone(),
                    expanded_range: expanded_range.clone(),
                    macro_expansions: macro_expansions.clone(),
                    kind: fact.kind.clone(),
                },
            });

            let metadata = effects
                .iter()
                .find(|effect| effect.key == registered.effect)
                .expect("effect seed was emitted by a registered effect");
            let competing = effects
                .iter()
                .map(|effect| effect.justification)
                .collect::<Vec<_>>();
            for (probing, applicable_probing) in probing_modes() {
                let probe =
                    probe_marker_candidates(fact.marker_anchor_spans.iter().copied(), |span| {
                        effect_site_marker_block(
                            tcx,
                            local,
                            span,
                            metadata.justification,
                            &competing,
                            probing,
                        )
                    });
                record_effect_marker_probe(
                    tcx,
                    sources,
                    body,
                    AnnotationFactKind::new(
                        registered.effect.clone(),
                        AnnotationRole::Justification,
                    ),
                    PendingMarkerTarget::Effect(key.clone()),
                    probe,
                    applicable_probing,
                    Vec::new(),
                )?;
            }
        }
    }
    Ok(())
}

fn probing_modes() -> [(MarkerProbing, AnnotationProbingFact); 2] {
    [
        (
            MarkerProbing::SourceCallsite,
            AnnotationProbingFact::SourceCallsite,
        ),
        (
            MarkerProbing::MacroDefinitionFirst,
            AnnotationProbingFact::MacroDefinitionFirst,
        ),
    ]
}

fn pending_unverified_marker_probe<T>(
    kind: AnnotationFactKind,
    target: PendingMarkerTarget,
    probing: AnnotationProbingFact,
    probe: &MarkerProbe<T>,
) -> Option<PendingUnverifiedMarkerProbe> {
    let MarkerProbe::Unverified(reason) = probe else {
        return None;
    };
    Some(PendingUnverifiedMarkerProbe {
        kind,
        target,
        probing,
        reason: *reason,
    })
}

fn push_unverified_marker_probe(body: &mut PendingBody, probe: PendingUnverifiedMarkerProbe) {
    let marker_is_present = body.markers.iter().any(|marker| {
        marker.kind == probe.kind
            && marker.target == probe.target
            && marker.applicable_probing.contains(&probe.probing)
    });
    if marker_is_present {
        return;
    }
    if let Some(existing) = body.unverified_marker_probes.iter_mut().find(|existing| {
        existing.kind == probe.kind
            && existing.target == probe.target
            && existing.probing == probe.probing
    }) {
        existing.reason = existing.reason.merge(probe.reason);
    } else {
        body.unverified_marker_probes.push(probe);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_effect_marker_probe(
    tcx: TyCtxt<'_>,
    sources: &mut SourceTable,
    body: &mut PendingBody,
    kind: AnnotationFactKind,
    target: PendingMarkerTarget,
    probe: MarkerProbe<EffectMarkerBlock>,
    applicable_probing: AnnotationProbingFact,
    requirements: Vec<ContractRequirementFact>,
) -> Result<(), AnalysisError> {
    if let Some(unverified) =
        pending_unverified_marker_probe(kind.clone(), target.clone(), applicable_probing, &probe)
    {
        push_unverified_marker_probe(body, unverified);
    }
    if let MarkerProbe::Present(marker) = probe {
        push_effect_marker(
            tcx,
            sources,
            body,
            kind,
            target,
            marker,
            applicable_probing,
            requirements,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn push_effect_marker(
    tcx: TyCtxt<'_>,
    sources: &mut SourceTable,
    body: &mut PendingBody,
    kind: AnnotationFactKind,
    target: PendingMarkerTarget,
    marker: EffectMarkerBlock,
    applicable_probing: AnnotationProbingFact,
    requirements: Vec<ContractRequirementFact>,
) -> Result<(), AnalysisError> {
    body.unverified_marker_probes.retain(|probe| {
        probe.kind != kind || probe.target != target || probe.probing != applicable_probing
    });
    let justification_count = marker.justification_count;
    let source_range = sources.range(tcx, marker.span)?;
    let satisfactions = marker
        .satisfactions
        .into_iter()
        .map(|satisfaction| AnnotationSatisfactionFact {
            requirement: satisfaction.requirement,
            reason: satisfaction.reason,
            structural_path: satisfaction.path,
        })
        .collect::<Vec<_>>();
    let identity = format!("{kind:?}|{:?}", marker.key);
    let key = format!(
        "{identity}|{target:?}|{source_range:?}|{satisfactions:?}|{requirements:?}|{justification_count}"
    );
    if let Some(existing) = body.markers.iter_mut().find(|pending| pending.key == key) {
        push_unique(&mut existing.applicable_probing, applicable_probing);
    } else {
        body.markers.push(PendingMarker {
            justification_count,
            key,
            identity,
            kind,
            source_range,
            target,
            applicable_probing: vec![applicable_probing],
            satisfactions,
            requirements,
        });
    }
    Ok(())
}

fn effect_requirements(
    declaration_target: Option<&FunctionTargetFact>,
    runtime_target: &CallTargetFact,
    effect: &EffectKey,
) -> Vec<ContractRequirementFact> {
    runtime_target
        .function_target()
        .and_then(|target| target.contracts.get(effect))
        .or_else(|| declaration_target.and_then(|target| target.contracts.get(effect)))
        .map_or_else(Vec::new, |contract| contract.requirements.clone())
}

fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

struct PendingBody {
    function: FunctionId,
    provenance: FunctionFactProvenance,
    callable_adapter: Option<CallableAdapter>,
    display_path: String,
    attributes: FunctionAttributesFact,
    contract_declaration: Option<FunctionTargetFact>,
    source_range: Option<SourceRangeFact>,
    calls: Vec<PendingCall>,
    effects: Vec<PendingEffect>,
    markers: Vec<PendingMarker>,
    unverified_marker_probes: Vec<PendingUnverifiedMarkerProbe>,
}

impl PendingBody {
    fn push_contract_marker(&mut self, kind: AnnotationFactKind, contract: ContractFact) {
        self.markers.push(PendingMarker {
            justification_count: 0,
            key: format!("{kind:?}|function|{:?}", contract.source_range),
            identity: format!("{kind:?}|function|{:?}", contract.source_range),
            kind,
            source_range: contract.source_range,
            target: PendingMarkerTarget::Function,
            applicable_probing: vec![
                AnnotationProbingFact::SourceCallsite,
                AnnotationProbingFact::MacroDefinitionFirst,
            ],
            satisfactions: Vec::new(),
            requirements: contract.requirements,
        });
    }

    fn finish(mut self) -> Result<FunctionFact, AnalysisError> {
        self.calls.sort_by(|left, right| left.key.cmp(&right.key));
        self.effects.sort_by(|left, right| left.key.cmp(&right.key));
        self.markers.sort_by(|left, right| left.key.cmp(&right.key));

        let mut call_ids = BTreeMap::new();
        let calls = self
            .calls
            .into_iter()
            .enumerate()
            .map(|(index, mut pending)| {
                let id = local_id(index, "call")?;
                pending.call.id = CallId::new(id);
                call_ids.insert(pending.key, pending.call.id);
                Ok(pending.call)
            })
            .collect::<Result<Vec<_>, AnalysisError>>()?;
        let mut effect_ids = BTreeMap::new();
        let effects = self
            .effects
            .into_iter()
            .enumerate()
            .map(|(index, mut pending)| {
                let id = local_id(index, "effect")?;
                pending.effect.id = EffectId::new(id);
                effect_ids.insert(pending.key, pending.effect.id);
                Ok(pending.effect)
            })
            .collect::<Result<Vec<_>, AnalysisError>>()?;
        let markers = self
            .markers
            .into_iter()
            .enumerate()
            .map(|(index, pending)| {
                let target = match pending.target {
                    PendingMarkerTarget::Function => AnnotationTargetFact::Function(self.function),
                    PendingMarkerTarget::Call(key) => {
                        AnnotationTargetFact::Call(*call_ids.get(&key).ok_or_else(|| {
                            AnalysisError::new("marker refers to an unknown extracted call")
                        })?)
                    }
                    PendingMarkerTarget::Effect(key) => {
                        AnnotationTargetFact::Effect(*effect_ids.get(&key).ok_or_else(|| {
                            AnalysisError::new("marker refers to an unknown extracted effect")
                        })?)
                    }
                };
                Ok(AnnotationFact {
                    justification_count: pending.justification_count,
                    id: MarkerId::new(local_id(index, "marker")?),
                    identity: pending.identity,
                    kind: pending.kind,
                    source_range: pending.source_range,
                    target,
                    applicable_probing: pending.applicable_probing,
                    satisfactions: pending.satisfactions,
                    requirements: pending.requirements,
                })
            })
            .collect::<Result<Vec<_>, AnalysisError>>()?;
        let unverified_marker_probes =
            finish_unverified_marker_probes(self.unverified_marker_probes, &call_ids, &effect_ids)?;

        Ok(FunctionFact {
            function: self.function,
            provenance: self.provenance,
            callable_adapter: self.callable_adapter,
            display_path: self.display_path,
            attributes: self.attributes,
            contract_declaration: self.contract_declaration,
            source_range: self.source_range,
            calls,
            effects,
            markers,
            unverified_marker_probes,
        })
    }
}

fn finish_unverified_marker_probes(
    mut probes: Vec<PendingUnverifiedMarkerProbe>,
    call_ids: &BTreeMap<String, CallId>,
    effect_ids: &BTreeMap<String, EffectId>,
) -> Result<Vec<UnverifiedMarkerProbeFact>, AnalysisError> {
    probes.sort_by(|left, right| {
        (&left.kind, &left.target, &left.probing).cmp(&(&right.kind, &right.target, &right.probing))
    });
    probes
        .into_iter()
        .map(|pending| {
            let target = match pending.target {
                PendingMarkerTarget::Function => {
                    return Err(AnalysisError::new(
                        "unverified marker probe has a function target",
                    ));
                }
                PendingMarkerTarget::Call(key) => {
                    AnnotationTargetFact::Call(*call_ids.get(&key).ok_or_else(|| {
                        AnalysisError::new(
                            "unverified marker probe refers to an unknown extracted call",
                        )
                    })?)
                }
                PendingMarkerTarget::Effect(key) => {
                    AnnotationTargetFact::Effect(*effect_ids.get(&key).ok_or_else(|| {
                        AnalysisError::new(
                            "unverified marker probe refers to an unknown extracted effect",
                        )
                    })?)
                }
            };
            Ok(UnverifiedMarkerProbeFact {
                kind: pending.kind,
                target,
                probing: pending.probing,
                reason: pending.reason,
            })
        })
        .collect()
}

fn local_id(index: usize, label: &str) -> Result<u32, AnalysisError> {
    u32::try_from(index)
        .map_err(|_| AnalysisError::new(format!("too many {label} facts in one function body")))
}

struct PendingCall {
    key: String,
    call: CallFact,
}

struct PendingEffect {
    key: String,
    effect: EffectFact,
}

struct PendingMarker {
    justification_count: usize,
    key: String,
    identity: String,
    kind: AnnotationFactKind,
    source_range: Option<SourceRangeFact>,
    target: PendingMarkerTarget,
    applicable_probing: Vec<AnnotationProbingFact>,
    satisfactions: Vec<AnnotationSatisfactionFact>,
    requirements: Vec<ContractRequirementFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PendingMarkerTarget {
    Function,
    Call(String),
    Effect(String),
}

struct PendingUnverifiedMarkerProbe {
    kind: AnnotationFactKind,
    target: PendingMarkerTarget,
    probing: AnnotationProbingFact,
    reason: UnverifiedMarkerProbeReason,
}

struct SourceTable {
    manifest_dir: Option<PathBuf>,
    source_ids: BTreeMap<StableSourceFileId, SourceFileId>,
    files: BTreeMap<SourceFileId, SourceFileFact>,
    definitions: BTreeMap<StableDefPathHash, DefinitionSourceFact>,
}

impl SourceTable {
    fn new(manifest_dir: Option<PathBuf>) -> Self {
        Self {
            manifest_dir,
            source_ids: BTreeMap::new(),
            files: BTreeMap::new(),
            definitions: BTreeMap::new(),
        }
    }

    fn record_loaded_package_sources(&mut self, tcx: TyCtxt<'_>) {
        for file in tcx.sess.source_map().files().iter() {
            if self.logical_path(file).is_some() {
                self.record_file(file);
            }
        }
    }

    fn record_definition(&mut self, tcx: TyCtxt<'_>, def_id: DefId) -> Result<(), AnalysisError> {
        let span = tcx.def_span(def_id);
        let Some(source_range) = self.range(tcx, span)? else {
            return Ok(());
        };
        let start_line = u32::try_from(tcx.sess.source_map().lookup_char_pos(span.lo()).line)
            .map_err(|_| {
                AnalysisError::new(format!(
                    "definition `{}` starts beyond the supported source line range",
                    canonical_namespace(tcx, def_id)
                ))
            })?;
        let definition = StableDefPathHash::from_def_id(tcx, def_id);
        let fact = DefinitionSourceFact {
            definition,
            display_path: canonical_namespace(tcx, def_id),
            source_range,
            start_line,
        };
        if let Some(previous) = self.definitions.insert(definition, fact.clone())
            && previous != fact
        {
            return Err(AnalysisError::new(format!(
                "definition `{}` has conflicting source provenance",
                fact.display_path
            )));
        }
        Ok(())
    }

    fn range(
        &mut self,
        tcx: TyCtxt<'_>,
        span: Span,
    ) -> Result<Option<SourceRangeFact>, AnalysisError> {
        if span.is_dummy() {
            return Ok(None);
        }
        let file = tcx.sess.source_map().lookup_source_file(span.lo());
        if span.lo() < file.start_pos || span.hi() > file.end_position() {
            return Err(AnalysisError::new(format!(
                "span {}..{} crosses source-file boundary `{}`",
                span.lo().0,
                span.hi().0,
                file.name.prefer_local_unconditionally()
            )));
        }
        let id = self.record_file(&file);
        Ok(Some(SourceRangeFact {
            file: id,
            byte_start: u64::from(span.lo().0 - file.start_pos.0),
            byte_end: u64::from(span.hi().0 - file.start_pos.0),
        }))
    }

    fn record_file(&mut self, file: &SourceFile) -> SourceFileId {
        if let Some(id) = self.source_ids.get(&file.stable_id) {
            return id.clone();
        }
        let id = stable_source_file_id(file);
        let logical_path = self.logical_path(file);
        self.files
            .entry(id.clone())
            .or_insert_with(|| SourceFileFact {
                id: id.clone(),
                filename: source_filename(file),
                logical_path,
                content_hash: file.src_hash.to_string(),
                byte_len: u64::from(file.normalized_source_len.to_u32()),
            });
        self.source_ids.insert(file.stable_id, id.clone());
        id
    }

    fn logical_path(&self, file: &SourceFile) -> Option<String> {
        let manifest_dir = self.manifest_dir.as_deref()?;
        let FileName::Real(filename) = &file.name else {
            return None;
        };
        filename
            .local_path()
            .and_then(|source_path| package_relative_logical_path(manifest_dir, source_path))
    }

    fn into_facts(self) -> (Vec<SourceFileFact>, Vec<DefinitionSourceFact>) {
        (
            self.files.into_values().collect(),
            self.definitions.into_values().collect(),
        )
    }
}

fn package_relative_logical_path(manifest_dir: &Path, source_path: &Path) -> Option<String> {
    let source_path = if source_path.is_relative() {
        std::path::absolute(source_path).ok()?
    } else {
        source_path.to_owned()
    };
    let relative = match (
        std::fs::canonicalize(manifest_dir),
        std::fs::canonicalize(&source_path),
    ) {
        (Ok(manifest_dir), Ok(source_path)) => source_path
            .strip_prefix(manifest_dir)
            .ok()
            .map(Path::to_path_buf)?,
        _ => source_path
            .strip_prefix(manifest_dir)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                let canonical_manifest = std::fs::canonicalize(manifest_dir).ok()?;
                source_path
                    .strip_prefix(canonical_manifest)
                    .ok()
                    .map(Path::to_path_buf)
            })?,
    };
    let segments = relative
        .components()
        .map(|component| match component {
            Component::Normal(segment) => segment.to_str(),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let logical_path = segments.join("/");
    is_portable_source_path(&logical_path).then_some(logical_path)
}

#[cfg(test)]
mod tests {
    use super::package_relative_logical_path;
    use reachability::{
        DynDispatchVTableEdges, FnPointerEdges, ReachabilityEdgeKind, ReachabilityHalt,
    };
    use rustc_hir::def_id::{CRATE_DEF_ID, DefId, DefIndex};
    use rustc_span::{BytePos, Span};
    use std::fs;
    use tempfile::tempdir;

    use super::{
        PendingMarkerTarget, RawEffectGroupResolver, extraction_options, probing_modes,
        reachability_edge_description, reachability_halt_description,
    };
    use crate::artifact::UnverifiedMarkerProbeReason;
    use crate::artifact::{AnnotationProbingFact, CallSiteId, EffectGroupId, EffectKind};
    use crate::effects::visit::{
        HirCallSeed, HirEffectGroup, HirEffectGroupSeed, HirEffectPassAuxiliary,
        HirEffectPassOutput, HirEffectSeed,
    };
    use crate::source_markers::MarkerProbe;

    fn span(start: u32, end: u32) -> Span {
        Span::with_root_ctxt(BytePos(start), BytePos(end))
    }

    fn effect_group_id(raw: usize) -> EffectGroupId {
        EffectGroupId::new(u32::try_from(raw).expect("test safety group fits in u32"))
    }

    fn call_site_id(raw: usize) -> CallSiteId {
        CallSiteId::new(u32::try_from(raw).expect("test call site fits in u32"))
    }

    #[test]
    fn extraction_never_attributes_callable_candidates_to_call_sites() {
        let options = extraction_options();
        assert_eq!(
            options.dyn_dispatch_vtable_edges,
            DynDispatchVTableEdges::CallSites
        );
        assert_eq!(options.fn_pointer_edges, FnPointerEdges::ReifySites);
    }

    #[test]
    fn extraction_enumerates_both_marker_probing_modes() {
        assert_eq!(
            probing_modes().map(|(_, mode)| mode),
            [
                AnnotationProbingFact::SourceCallsite,
                AnnotationProbingFact::MacroDefinitionFirst
            ]
        );
    }

    #[test]
    fn extraction_only_materializes_unverified_marker_probe_gaps() {
        let target = PendingMarkerTarget::Effect(String::from("effect-0"));

        assert!(
            super::pending_unverified_marker_probe(
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                target.clone(),
                AnnotationProbingFact::SourceCallsite,
                &MarkerProbe::Present(()),
            )
            .is_none()
        );
        assert!(
            super::pending_unverified_marker_probe::<()>(
                crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                    crate::artifact::AnnotationRole::Justification
                ),
                target.clone(),
                AnnotationProbingFact::SourceCallsite,
                &MarkerProbe::VerifiedAbsent,
            )
            .is_none()
        );
        let unverified = super::pending_unverified_marker_probe::<()>(
            crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification,
            ),
            target,
            AnnotationProbingFact::SourceCallsite,
            &MarkerProbe::Unverified(UnverifiedMarkerProbeReason::SourceUnavailable),
        )
        .expect("unverified probes need one sparse artifact fact");

        assert_eq!(
            unverified.kind,
            crate::effects::annotation_kind::<crate::effects::panic::Panic>(
                crate::artifact::AnnotationRole::Justification
            )
        );
        assert_eq!(unverified.probing, AnnotationProbingFact::SourceCallsite);
        assert_eq!(
            unverified.reason,
            UnverifiedMarkerProbeReason::SourceUnavailable
        );
    }

    #[test]
    fn reachability_failures_have_stable_human_descriptions() {
        assert_eq!(
            reachability_halt_description(&ReachabilityHalt::NodeLimitReached { limit: 42 }),
            "artifact reachability analysis reached the configured node limit (42)"
        );
        assert_eq!(
            reachability_edge_description(ReachabilityEdgeKind::DirectCall),
            "direct call"
        );
        assert_eq!(
            reachability_edge_description(ReachabilityEdgeKind::FnPointerReify),
            "function-to-pointer conversion"
        );
        assert_eq!(
            reachability_edge_description(ReachabilityEdgeKind::Assert),
            "compiler check"
        );
    }

    #[test]
    fn call_grouping_prefers_the_innermost_thir_scope_and_reuses_standalone_sites() {
        let owner = CRATE_DEF_ID.to_def_id();
        let outer = HirEffectGroup {
            id: 0,
            span: span(10, 50),
        };
        let inner = HirEffectGroup {
            id: 1,
            span: span(20, 40),
        };
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: vec![
                    HirEffectGroupSeed {
                        owner,
                        effect_group: outer,
                    },
                    HirEffectGroupSeed {
                        owner,
                        effect_group: inner,
                    },
                ],
                calls: Vec::new(),
            },
            seeds: vec![HirEffectSeed {
                owner,
                kind: EffectKind::new("raw-pointer-dereference"),
                span: span(30, 31),
                marker_anchor_spans: vec![span(20, 40), span(30, 31)],
                effect_group: Some(inner),
            }],
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let outer_call = resolver
            .group_for_call(owner, span(15, 16), None)
            .expect("outer group");
        assert_eq!(outer_call.effect_group, effect_group_id(outer.id));
        assert!(!outer_call.suppressed_by_compiler_context);
        assert_eq!(outer_call.declaration_callee, None);
        assert_eq!(outer_call.marker_scope_span, Some(outer.span));

        let inner_call = resolver
            .group_for_call(owner, span(30, 31), None)
            .expect("inner group");
        assert_eq!(inner_call.effect_group, effect_group_id(inner.id));
        assert_ne!(inner_call.call_site, outer_call.call_site);
        assert!(!inner_call.suppressed_by_compiler_context);
        assert_eq!(inner_call.declaration_callee, None);
        assert_eq!(inner_call.marker_scope_span, Some(inner.span));

        let first = resolver
            .group_for_call(owner, span(60, 61), None)
            .expect("standalone group");
        let second = resolver
            .group_for_call(owner, span(60, 61), None)
            .expect("same standalone group");
        assert_ne!(first.effect_group, outer_call.effect_group);
        assert_ne!(first.effect_group, inner_call.effect_group);
        assert_ne!(first.call_site, outer_call.call_site);
        assert_ne!(first.call_site, inner_call.call_site);
        assert!(!first.suppressed_by_compiler_context);
        assert_eq!(first.declaration_callee, None);
        assert_eq!(first.marker_scope_span, None);
        assert_eq!(second, first);
    }

    #[test]
    fn call_grouping_disambiguates_desugared_calls_by_callee() {
        let owner = CRATE_DEF_ID.to_def_id();
        let first_callee = DefId::local(DefIndex::from_u32(1));
        let second_callee = DefId::local(DefIndex::from_u32(2));
        let unmatched_callee = DefId::local(DefIndex::from_u32(3));
        let second_declaration_callee = DefId::local(DefIndex::from_u32(4));
        let shared_span = span(10, 40);
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: Vec::new(),
                calls: vec![
                    HirCallSeed {
                        owner,
                        callee: Some(first_callee),
                        declaration_callee: Some(first_callee),
                        suppressed_by_compiler_context: false,
                        call_site: 0,
                        span: shared_span,
                        effect_group: HirEffectGroup {
                            id: 0,
                            span: shared_span,
                        },
                    },
                    HirCallSeed {
                        owner,
                        callee: Some(second_callee),
                        declaration_callee: Some(second_declaration_callee),
                        suppressed_by_compiler_context: true,
                        call_site: 1,
                        span: shared_span,
                        effect_group: HirEffectGroup {
                            id: 1,
                            span: shared_span,
                        },
                    },
                ],
            },
            seeds: Vec::new(),
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let matched = resolver
            .group_for_call(owner, shared_span, Some(second_callee))
            .expect("callee identifies one desugared call");
        assert_eq!(
            matched.effect_group,
            effect_group_id(facts.auxiliary.calls[1].effect_group.id)
        );
        assert_eq!(
            matched.call_site,
            call_site_id(facts.auxiliary.calls[1].call_site)
        );
        assert!(matched.suppressed_by_compiler_context);
        assert_eq!(matched.declaration_callee, Some(second_declaration_callee));

        let unmatched = resolver
            .group_for_call(owner, shared_span, Some(unmatched_callee))
            .expect("unmatched compiler edge gets a standalone identity");
        for call in &facts.auxiliary.calls {
            assert_ne!(
                unmatched.effect_group,
                effect_group_id(call.effect_group.id)
            );
            assert_ne!(unmatched.call_site, call_site_id(call.call_site));
        }
        assert!(!unmatched.suppressed_by_compiler_context);
        assert_eq!(unmatched.declaration_callee, None);
    }

    #[test]
    fn call_grouping_keeps_only_a_consensus_declaration_callee() {
        let owner = CRATE_DEF_ID.to_def_id();
        let first_callee = DefId::local(DefIndex::from_u32(1));
        let second_callee = DefId::local(DefIndex::from_u32(2));
        let shared_span = span(10, 40);
        let shared_group = HirEffectGroup {
            id: 0,
            span: shared_span,
        };
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: Vec::new(),
                calls: vec![
                    HirCallSeed {
                        owner,
                        callee: Some(first_callee),
                        declaration_callee: Some(first_callee),
                        suppressed_by_compiler_context: false,
                        call_site: 0,
                        span: shared_span,
                        effect_group: shared_group,
                    },
                    HirCallSeed {
                        owner,
                        callee: Some(second_callee),
                        declaration_callee: Some(second_callee),
                        suppressed_by_compiler_context: false,
                        call_site: 0,
                        span: shared_span,
                        effect_group: shared_group,
                    },
                ],
            },
            seeds: Vec::new(),
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let call_groups = resolver
            .group_for_call(owner, shared_span, None)
            .expect("shared raw site remains a valid group");
        assert_eq!(call_groups.effect_group, effect_group_id(shared_group.id));
        assert_eq!(
            call_groups.call_site,
            call_site_id(facts.auxiliary.calls[0].call_site)
        );
        assert!(!call_groups.suppressed_by_compiler_context);
        assert_eq!(call_groups.declaration_callee, None);
    }

    #[test]
    fn a_mismatched_callee_gets_an_independent_call_identity() {
        let owner = CRATE_DEF_ID.to_def_id();
        let declaration_callee = DefId::local(DefIndex::from_u32(1));
        let requested_callee = DefId::local(DefIndex::from_u32(2));
        let shared_span = span(10, 40);
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: Vec::new(),
                calls: vec![HirCallSeed {
                    owner,
                    callee: Some(declaration_callee),
                    declaration_callee: Some(declaration_callee),
                    suppressed_by_compiler_context: true,
                    call_site: 0,
                    span: shared_span,
                    effect_group: HirEffectGroup {
                        id: 0,
                        span: shared_span,
                    },
                }],
            },
            seeds: Vec::new(),
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let call_groups = resolver
            .group_for_call(owner, shared_span, Some(requested_callee))
            .expect("a different known callee gets a standalone identity");
        assert_ne!(
            call_groups.effect_group,
            effect_group_id(facts.auxiliary.calls[0].effect_group.id)
        );
        assert_ne!(
            call_groups.call_site,
            call_site_id(facts.auxiliary.calls[0].call_site)
        );
        assert!(!call_groups.suppressed_by_compiler_context);
        assert_eq!(call_groups.declaration_callee, None);
    }

    #[test]
    fn structural_edges_get_a_stable_identity_distinct_from_thir_calls() {
        let owner = CRATE_DEF_ID.to_def_id();
        let first_callee = DefId::local(DefIndex::from_u32(1));
        let second_callee = DefId::local(DefIndex::from_u32(2));
        let shared_span = span(10, 40);
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: Vec::new(),
                calls: vec![
                    HirCallSeed {
                        owner,
                        callee: Some(first_callee),
                        declaration_callee: Some(first_callee),
                        suppressed_by_compiler_context: false,
                        call_site: 0,
                        span: shared_span,
                        effect_group: HirEffectGroup {
                            id: 0,
                            span: shared_span,
                        },
                    },
                    HirCallSeed {
                        owner,
                        callee: Some(second_callee),
                        declaration_callee: Some(second_callee),
                        suppressed_by_compiler_context: false,
                        call_site: 1,
                        span: shared_span,
                        effect_group: HirEffectGroup {
                            id: 1,
                            span: shared_span,
                        },
                    },
                ],
            },
            seeds: Vec::new(),
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let first = resolver
            .group_for_structural_edge(owner, shared_span)
            .expect("structural edge gets its own source identity");
        let second = resolver
            .group_for_structural_edge(owner, shared_span)
            .expect("same structural edge reuses its identity");
        for call in &facts.auxiliary.calls {
            assert_ne!(first.effect_group, effect_group_id(call.effect_group.id));
            assert_ne!(first.call_site, call_site_id(call.call_site));
        }
        assert!(!first.suppressed_by_compiler_context);
        assert_eq!(first.declaration_callee, None);
        assert_eq!(second, first);
    }

    #[test]
    fn standalone_operation_anchors_leave_structural_edges_independent() {
        let owner = CRATE_DEF_ID.to_def_id();
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: Vec::new(),
                calls: Vec::new(),
            },
            seeds: vec![HirEffectSeed {
                owner,
                kind: EffectKind::new("raw-pointer-dereference"),
                span: span(10, 40),
                marker_anchor_spans: vec![span(10, 40)],
                effect_group: Some(HirEffectGroup {
                    id: 0,
                    span: span(10, 40),
                }),
            }],
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let edge_groups = resolver
            .group_for_structural_edge(owner, span(20, 21))
            .expect("structural edge gets a standalone identity");
        assert_ne!(
            edge_groups.effect_group,
            effect_group_id(
                facts.seeds[0]
                    .effect_group
                    .expect("safety operation group")
                    .id,
            )
        );
        assert!(!edge_groups.suppressed_by_compiler_context);
        assert_eq!(edge_groups.declaration_callee, None);
    }

    #[test]
    fn ambiguous_containing_unsafe_scopes_use_a_fresh_group() {
        let owner = CRATE_DEF_ID.to_def_id();
        let shared_scope = span(10, 40);
        let facts = HirEffectPassOutput {
            auxiliary: HirEffectPassAuxiliary {
                groups: vec![
                    HirEffectGroupSeed {
                        owner,
                        effect_group: HirEffectGroup {
                            id: 0,
                            span: shared_scope,
                        },
                    },
                    HirEffectGroupSeed {
                        owner,
                        effect_group: HirEffectGroup {
                            id: 1,
                            span: shared_scope,
                        },
                    },
                ],
                calls: Vec::new(),
            },
            seeds: Vec::new(),
        };
        let mut resolver = RawEffectGroupResolver::new(&facts);

        let edge_groups = resolver
            .group_for_structural_edge(owner, span(20, 21))
            .expect("ambiguous containment degrades to a fresh group");
        for group in &facts.auxiliary.groups {
            assert_ne!(
                edge_groups.effect_group,
                effect_group_id(group.effect_group.id)
            );
        }
        assert!(!edge_groups.suppressed_by_compiler_context);
        assert_eq!(edge_groups.declaration_callee, None);
    }

    #[test]
    fn logical_source_paths_are_real_portable_and_package_relative() {
        let temporary = tempdir().expect("temporary directory");
        let package = temporary.path().join("package");
        let source = package.join("src").join("nested").join("lib.rs");
        let outside = temporary.path().join("outside.rs");
        fs::create_dir_all(source.parent().expect("source parent"))
            .expect("create package source directory");
        fs::write(&source, "pub fn sample() {}\n").expect("write package source");
        fs::write(&outside, "pub fn outside() {}\n").expect("write outside source");

        assert_eq!(
            package_relative_logical_path(&package, &source),
            Some(String::from("src/nested/lib.rs"))
        );
        assert_eq!(package_relative_logical_path(&package, &outside), None);
        assert_eq!(
            package_relative_logical_path(&package, &package.join("src/missing.rs")),
            Some(String::from("src/missing.rs")),
            "rustc may have loaded a source that disappeared before extraction"
        );

        #[cfg(unix)]
        for filename in ["odd:name.rs", r"odd\name.rs"] {
            let unrepresentable = package.join("src").join(filename);
            fs::write(&unrepresentable, "pub fn odd() {}\n")
                .expect("write source with a nonportable Unix filename");
            assert_eq!(
                package_relative_logical_path(&package, &unrepresentable),
                None,
                "source selectors cannot represent {filename:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn logical_source_paths_use_physical_package_containment_for_symlinks() {
        use std::os::unix::fs::symlink;

        let temporary = tempdir().expect("temporary directory");
        let package = temporary.path().join("package");
        let source = package.join("src/lib.rs");
        fs::create_dir_all(source.parent().expect("source parent"))
            .expect("create package source directory");
        fs::write(&source, "pub fn sample() {}\n").expect("write package source");

        let package_alias = temporary.path().join("package-alias");
        symlink(&package, &package_alias).expect("create package alias");
        assert_eq!(
            package_relative_logical_path(&package, &package_alias.join("src/lib.rs")),
            Some(String::from("src/lib.rs")),
            "a source spelling that resolves into the package should retain its logical path"
        );

        let outside = temporary.path().join("outside");
        fs::create_dir_all(&outside).expect("create outside directory");
        fs::write(outside.join("external.rs"), "pub fn external() {}\n")
            .expect("write outside source");
        symlink(&outside, package.join("src/linked")).expect("create escaping source alias");
        assert_eq!(
            package_relative_logical_path(&package, &package.join("src/linked/external.rs")),
            None,
            "a package-local symlink must not attribute an external source to the package"
        );
    }
}
