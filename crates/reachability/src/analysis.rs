use std::collections::{HashMap, HashSet, VecDeque};

use rustc_hir::def_id::{CrateNum, DefId, LocalDefId};
use rustc_middle::ty::{self, GenericArgs, Instance, InstanceKind, TyCtxt, TypeVisitableExt};
use rustc_span::Span;

use crate::body::BodyEdge;
use crate::body::collect_body_edges;
use crate::graph::{
    CallableEdgeInfo, ReachabilityEdge, ReachabilityEdgeId, ReachabilityEdgeKind,
    ReachabilityGraph, ReachabilityNodeExpansion, ReachabilityNodeId, ReachabilityNodeKind,
    ReachabilitySnapshot,
};
use crate::hooks::{ReachabilityHalt, ReachabilityHooks};

/// Starting point for reachability analysis.
#[derive(Debug, Clone, Copy)]
pub enum ReachabilityRoot<'tcx> {
    /// Local HIR body.
    ///
    /// Generic local bodies are analyzed with identity generic arguments.
    /// Calls that still require trait/impl selection are recorded as indirect
    /// boundaries instead of guessing a downstream implementation.
    LocalBody(LocalDefId),
    /// Concrete function instance.
    ///
    /// This is the preferred root when analyzing monomorphized code, including
    /// generic functions after rustc has selected concrete type arguments.
    Instance(Instance<'tcx>),
}

impl From<LocalDefId> for ReachabilityRoot<'_> {
    fn from(def_id: LocalDefId) -> Self {
        Self::LocalBody(def_id)
    }
}

impl<'tcx> From<Instance<'tcx>> for ReachabilityRoot<'tcx> {
    fn from(instance: Instance<'tcx>) -> Self {
        Self::Instance(instance)
    }
}

/// Converts a query root into the function instance used for traversal.
pub trait IntoInstance<'tcx> {
    fn into_instance(self, tcx: TyCtxt<'tcx>) -> Instance<'tcx>;
}

impl<'tcx> IntoInstance<'tcx> for ReachabilityRoot<'tcx> {
    fn into_instance(self, tcx: TyCtxt<'tcx>) -> Instance<'tcx> {
        match self {
            Self::Instance(instance) => instance,
            Self::LocalBody(def_id) => Instance::new_raw(
                def_id.to_def_id(),
                GenericArgs::identity_for_item(tcx, def_id.to_def_id()),
            ),
        }
    }
}

impl<'tcx> IntoInstance<'tcx> for Instance<'tcx> {
    fn into_instance(self, _tcx: TyCtxt<'tcx>) -> Instance<'tcx> {
        self
    }
}

/// Artifact boundary used while expanding reached function instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactScope {
    /// Expand instances defined by a crate containing a query root and
    /// compiler-generated drop glue.
    ///
    /// Calls into another crate remain recorded and are classified as
    /// [`ReachabilityNodeExpansion::DifferentArtifact`].
    RootArtifact,
    /// Expand instances from any crate when their MIR is available.
    AllArtifacts,
}

/// Options controlling graph traversal.
#[derive(Debug, Clone, Copy)]
pub struct ReachabilityOptions {
    /// Maximum number of function instances to visit.
    ///
    /// The limit counts visited function nodes, not compiler artifact nodes.
    /// When reached, the snapshot is returned with
    /// [`ReachabilityHalt::NodeLimitReached`].
    pub node_limit: Option<usize>,
    /// Which artifacts may have their function bodies expanded.
    pub artifact_scope: ArtifactScope,
    /// Where concrete vtable method edges introduced by dynamic object casts
    /// should be recorded.
    pub dyn_dispatch_vtable_edges: DynDispatchVTableEdges,
    /// Where concrete function-pointer targets introduced by reification
    /// should be recorded.
    pub fn_pointer_edges: FnPointerEdges,
}

impl Default for ReachabilityOptions {
    fn default() -> Self {
        Self {
            node_limit: None,
            artifact_scope: ArtifactScope::AllArtifacts,
            dyn_dispatch_vtable_edges: DynDispatchVTableEdges::CastSites,
            fn_pointer_edges: FnPointerEdges::ReifySites,
        }
    }
}

/// Source locations used for concrete vtable methods introduced by dynamic
/// object casts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynDispatchVTableEdges {
    /// Record concrete vtable methods at the object unsizing cast.
    CastSites,
    /// Record concrete vtable methods at dynamic dispatch call sites.
    ///
    /// A query-local RTA approximation: reachable casts supply concrete receiver
    /// types, and only the invoked method is resolved for compatible types.
    CallSites,
}

/// Source locations used for concrete function-pointer targets introduced by
/// function item or closure reification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnPointerEdges {
    /// Record concrete callables at the reification site.
    ReifySites,
    /// Record concrete callables at function-pointer call sites.
    ///
    /// This is a shared-index, function-pointer-type-keyed approximation.
    /// Concrete targets observed by one query become graph edges that later
    /// queries against the same index can reuse. Each matching call site may
    /// therefore be connected to every target observed so far.
    CallSites,
}

/// Shared reachability index for one compiler context.
///
/// The index caches expanded outgoing edges per function instance and stores a
/// shared node/edge arena. [`query`](Self::query) performs a single-root BFS;
/// [`query_many`](Self::query_many) performs one shared BFS/fixed point for a
/// set of roots and returns a combined [`ReachabilitySnapshot`].
pub struct ReachabilityIndex<'tcx> {
    tcx: TyCtxt<'tcx>,
    graph: ReachabilityGraph<'tcx>,
    expanded_instances: HashSet<Instance<'tcx>>,
    callable_targets: HashMap<CallableEdgeInfo<'tcx>, Vec<Instance<'tcx>>>,
}

impl<'tcx> ReachabilityIndex<'tcx> {
    #[must_use]
    pub fn new(tcx: TyCtxt<'tcx>) -> Self {
        Self {
            tcx,
            graph: ReachabilityGraph::new(),
            expanded_instances: HashSet::new(),
            callable_targets: HashMap::new(),
        }
    }

    #[must_use]
    pub fn graph(&self) -> &ReachabilityGraph<'tcx> {
        &self.graph
    }

    /// Runs a single-root reachability query over the shared graph.
    pub fn query<R, H>(
        &mut self,
        root: R,
        hooks: &H,
        options: ReachabilityOptions,
    ) -> ReachabilitySnapshot
    where
        R: IntoInstance<'tcx>,
        H: ReachabilityHooks<'tcx>,
    {
        self.query_instances(&[root.into_instance(self.tcx)], hooks, options)
    }

    /// Runs one reachability query from every supplied root.
    ///
    /// Roots share a queue, visited-instance set, callable target index, and
    /// pending callable call sites. A target discovered from any root can
    /// therefore refine an earlier call site from any other root without a
    /// second discovery pass. The returned snapshot records every distinct
    /// supplied root at depth zero.
    ///
    /// Returns `None` when `roots` is empty.
    pub fn query_many<I, R, H>(
        &mut self,
        roots: I,
        hooks: &H,
        options: ReachabilityOptions,
    ) -> Option<ReachabilitySnapshot>
    where
        I: IntoIterator<Item = R>,
        R: IntoInstance<'tcx>,
        H: ReachabilityHooks<'tcx>,
    {
        let mut seen_roots = HashSet::new();
        let roots = roots
            .into_iter()
            .map(|root| root.into_instance(self.tcx))
            .filter(|root| seen_roots.insert(*root))
            .collect::<Vec<_>>();
        if roots.is_empty() {
            return None;
        }

        Some(self.query_instances(&roots, hooks, options))
    }

    fn query_instances<H>(
        &mut self,
        roots: &[Instance<'tcx>],
        hooks: &H,
        options: ReachabilityOptions,
    ) -> ReachabilitySnapshot
    where
        H: ReachabilityHooks<'tcx>,
    {
        debug_assert!(!roots.is_empty());
        let root_artifacts = roots
            .iter()
            .map(|root| root.def_id().krate)
            .collect::<HashSet<_>>();
        let root_node_ids = roots
            .iter()
            .map(|root| self.graph.node_for_instance(*root))
            .collect::<Vec<_>>();
        let snapshot = self.graph.snapshot_for_roots(&root_node_ids);
        let query = ReachabilityQuery {
            index: self,
            root_artifacts,
            hooks,
            options,
            visited_instances: HashSet::new(),
            visited_bridge_nodes: HashSet::new(),
            pending_indirect_calls: HashMap::new(),
            dyn_casts: HashMap::new(),
            pending_dyn_calls: HashMap::new(),
            queue: root_node_ids
                .into_iter()
                .map(|node_id| QueueItem { node_id, depth: 0 })
                .collect(),
            snapshot,
        };

        query.run()
    }

    fn ensure_expanded(&mut self, instance: Instance<'tcx>) {
        if self.expanded_instances.contains(&instance) {
            return;
        }

        let source = self.graph.node_for_instance(instance);
        for body_edge in collect_body_edges(self.tcx, instance) {
            self.push_body_edge(source, body_edge);
        }
        self.expanded_instances.insert(instance);
    }

    fn push_body_edge(&mut self, source: ReachabilityNodeId, body_edge: BodyEdge<'tcx>) {
        let mut current = source;
        for frame in macro_expansion_frames(body_edge.span) {
            let macro_node = self
                .graph
                .node_for_kind(ReachabilityNodeKind::MacroExpansion {
                    def_id: frame.def_id,
                });
            self.graph.push_edge(ReachabilityEdge::new(
                current,
                macro_node,
                source,
                ReachabilityEdgeKind::MacroExpansion,
                frame.call_site,
                None,
                None,
            ));
            current = macro_node;
        }

        let target = self.graph.node_for_kind(body_edge.target);
        self.graph.push_edge_with_callable(
            ReachabilityEdge::new(
                current,
                target,
                source,
                body_edge.kind,
                body_edge.span,
                body_edge.mir_location,
                body_edge.callee_span,
            ),
            body_edge.callable,
        );
    }

    fn expansion_blocker(
        &self,
        root_artifacts: &HashSet<CrateNum>,
        artifact_scope: ArtifactScope,
        instance: Instance<'tcx>,
    ) -> Option<ReachabilityNodeExpansion> {
        if artifact_scope == ArtifactScope::RootArtifact
            && !root_artifacts.contains(&instance.def_id().krate)
            && !matches!(instance.def, InstanceKind::DropGlue(..))
        {
            return Some(ReachabilityNodeExpansion::DifferentArtifact);
        }

        match instance.def {
            InstanceKind::Item(def_id) if !self.item_mir_available(def_id) => {
                Some(ReachabilityNodeExpansion::MirUnavailable)
            }
            InstanceKind::Intrinsic(..) | InstanceKind::Virtual(..) => {
                Some(ReachabilityNodeExpansion::UnsupportedInstance)
            }
            InstanceKind::Item(..)
            | InstanceKind::VTableShim(..)
            | InstanceKind::ReifyShim(..)
            | InstanceKind::FnPtrShim(..)
            | InstanceKind::ClosureOnceShim { .. }
            | InstanceKind::ConstructCoroutineInClosureShim { .. }
            | InstanceKind::FutureDropPollShim(..)
            | InstanceKind::DropGlue(..)
            | InstanceKind::CloneShim(..)
            | InstanceKind::ThreadLocalShim(..)
            | InstanceKind::FnPtrAddrShim(..)
            | InstanceKind::AsyncDropGlueCtorShim(..)
            | InstanceKind::AsyncDropGlue(..) => None,
        }
    }

    fn item_mir_available(&self, def_id: DefId) -> bool {
        if let Some(local) = def_id.as_local() {
            self.tcx.has_typeck_results(local) && self.tcx.hir_maybe_body_owned_by(local).is_some()
        } else {
            self.tcx.is_mir_available(def_id)
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct QueueItem {
    node_id: ReachabilityNodeId,
    depth: usize,
}

struct ReachabilityQuery<'a, 'tcx, H> {
    index: &'a mut ReachabilityIndex<'tcx>,
    root_artifacts: HashSet<CrateNum>,
    hooks: &'a H,
    options: ReachabilityOptions,
    visited_instances: HashSet<Instance<'tcx>>,
    visited_bridge_nodes: HashSet<ReachabilityNodeId>,
    pending_indirect_calls: HashMap<CallableEdgeInfo<'tcx>, Vec<PendingIndirectCallSite>>,
    dyn_casts: HashMap<DefId, Vec<crate::dyn_dispatch::DynCast<'tcx>>>,
    pending_dyn_calls: HashMap<DefId, Vec<PendingIndirectCallSite>>,
    queue: VecDeque<QueueItem>,
    snapshot: ReachabilitySnapshot,
}

#[derive(Debug, Clone, Copy)]
struct PendingIndirectCallSite {
    item: QueueItem,
    edge_id: ReachabilityEdgeId,
}

impl<'tcx, H> ReachabilityQuery<'_, 'tcx, H>
where
    H: ReachabilityHooks<'tcx>,
{
    fn run(mut self) -> ReachabilitySnapshot {
        self.traverse();
        self.snapshot
    }

    fn add_modeled_call(&mut self, original: ReachabilityEdgeId) -> Option<ReachabilityEdgeId> {
        let edge = self.index.graph.edge(original).clone();
        if !matches!(
            edge.kind,
            ReachabilityEdgeKind::DirectCall | ReachabilityEdgeKind::TailCall
        ) {
            return None;
        }
        let api = self.index.graph.node_instance(edge.target)?;
        let model = self.hooks.model_call(self.index.tcx, api)?;
        let tcx = self.index.tcx;
        let args = model.args;
        let instance = if args.has_param() {
            None
        } else {
            Instance::try_resolve(
                tcx,
                ty::TypingEnv::fully_monomorphized(),
                model.method,
                args,
            )
            .ok()
            .flatten()
        };
        // A function item has an exact invocation target. Bypass its callable
        // shim so the modeled edge retains that function's interface contracts.
        let instance = instance.map(|instance| {
            if let InstanceKind::FnPtrShim(_, receiver) = instance.def
                && let ty::FnDef(def, args) = *receiver.kind()
            {
                Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), def, args)
                    .ok()
                    .flatten()
                    .unwrap_or(instance)
            } else {
                instance
            }
        });
        let dynamic = instance.is_some_and(|i| matches!(i.def, InstanceKind::Virtual(..)));
        let target = match instance {
            Some(instance) => ReachabilityNodeKind::Instance(instance),
            None => ReachabilityNodeKind::IndirectCall {
                callee_ty: ty::Ty::new_fn_def(tcx, model.method, args),
            },
        };
        let target = self.index.graph.node_for_kind(target);
        if self
            .index
            .graph
            .outgoing_edges(edge.source)
            .iter()
            .any(|&id| {
                let existing = self.index.graph.edge(id);
                existing.kind == ReachabilityEdgeKind::ModeledCall
                    && existing.origin == edge.origin
                    && existing.target == target
                    && existing.mir_location == edge.mir_location
                    && existing.span == edge.span
            })
        {
            return None;
        }
        let callable = dynamic.then_some(CallableEdgeInfo::DynDispatch {
            method: model.method,
            args,
        });
        let id = self.index.graph.push_edge_with_callable(
            ReachabilityEdge::new(
                edge.source,
                target,
                edge.origin,
                ReachabilityEdgeKind::ModeledCall,
                edge.span,
                edge.mir_location,
                edge.callee_span,
            )
            .with_modeled_invocation(Some(model.kind)),
            callable,
        );
        Some(id)
    }

    fn traverse(&mut self) {
        while let Some(item) = self.queue.pop_front() {
            if let Some(instance) = self.index.graph.node_instance(item.node_id) {
                if self.visited_instances.contains(&instance) {
                    continue;
                }

                if let Some(limit) = self.options.node_limit
                    && self.visited_instances.len() >= limit
                {
                    self.mark_node_limit_frontier(item.node_id);
                    self.snapshot
                        .mark_halted(ReachabilityHalt::NodeLimitReached { limit });
                    return;
                }

                self.visited_instances.insert(instance);

                if let Some(expansion) = self.index.expansion_blocker(
                    &self.root_artifacts,
                    self.options.artifact_scope,
                    instance,
                ) {
                    self.snapshot.record_expansion(item.node_id, expansion);
                    continue;
                }

                if self.hooks.model_call(self.index.tcx, instance).is_some() {
                    self.snapshot
                        .record_expansion(item.node_id, ReachabilityNodeExpansion::PolicyBoundary);
                    continue;
                }
                self.index.ensure_expanded(instance);
                self.snapshot
                    .record_expansion(item.node_id, ReachabilityNodeExpansion::Expanded);
            } else if !self.visited_bridge_nodes.insert(item.node_id) {
                continue;
            }

            self.visit_outgoing_edges(item);
        }
    }

    fn visit_outgoing_edges(&mut self, item: QueueItem) {
        let mut outgoing = self.index.graph.outgoing_edges(item.node_id).to_vec();
        let modeled = outgoing
            .iter()
            .filter_map(|&id| self.add_modeled_call(id))
            .collect::<Vec<_>>();
        outgoing.extend(modeled);

        for edge_id in outgoing {
            if self.index.graph.edge_parent(edge_id).is_some() {
                continue;
            }
            self.register_dyn_cast(edge_id);
            self.register_erased_callable_target(edge_id);
            let edge = self.index.graph.edge(edge_id);
            if !self.edge_matches_options(edge) {
                continue;
            }

            self.accept_edge(item, edge_id);
            self.register_indirect_call_site(item, edge_id);
        }
    }

    fn accept_edge(&mut self, item: QueueItem, edge_id: ReachabilityEdgeId) {
        let edge = self.index.graph.edge(edge_id).clone();
        let first_reach = self
            .snapshot
            .record_edge(edge_id, edge.target, item.depth + 1);
        if let Some(target) = self.index.graph.node_instance(edge.target) {
            let should_descend = self.hooks.model_call(self.index.tcx, target).is_none()
                && self.hooks.should_descend(self.index.tcx, target);
            if !should_descend {
                self.snapshot
                    .record_expansion(edge.target, ReachabilityNodeExpansion::PolicyBoundary);
            } else if first_reach && !self.visited_instances.contains(&target) {
                self.queue.push_back(QueueItem {
                    node_id: edge.target,
                    depth: item.depth + 1,
                });
            }
        } else if first_reach {
            self.queue.push_back(QueueItem {
                node_id: edge.target,
                depth: item.depth + 1,
            });
        }
    }

    fn mark_node_limit_frontier(&mut self, current: ReachabilityNodeId) {
        let pending = std::iter::once(current)
            .chain(self.queue.iter().map(|item| item.node_id))
            .filter(|node| self.index.graph.node_instance(*node).is_some())
            .collect::<Vec<_>>();
        for node in pending {
            self.snapshot
                .record_expansion(node, ReachabilityNodeExpansion::NodeLimit);
        }
    }

    fn register_erased_callable_target(&mut self, edge_id: ReachabilityEdgeId) {
        let edge = self.index.graph.edge(edge_id);
        let Some(callable) = self.index.graph.edge_callable(edge_id) else {
            return;
        };
        if !is_callable_target_edge(edge.kind, callable) {
            return;
        }
        let Some(target) = self.index.graph.node_instance(edge.target) else {
            return;
        };

        if !insert_unique(
            self.index.callable_targets.entry(callable).or_default(),
            target,
        ) || !self.call_site_attribution_enabled(callable)
        {
            return;
        }
        let pending = self
            .pending_indirect_calls
            .get(&callable)
            .cloned()
            .unwrap_or_default();
        for call_site in pending {
            self.accept_callable_target_edge(call_site.item, call_site.edge_id, target);
        }
    }

    fn register_indirect_call_site(&mut self, item: QueueItem, edge_id: ReachabilityEdgeId) {
        if !matches!(
            self.index.graph.edge(edge_id).kind,
            ReachabilityEdgeKind::DirectCall
                | ReachabilityEdgeKind::TailCall
                | ReachabilityEdgeKind::IndirectCall
                | ReachabilityEdgeKind::ModeledCall
        ) {
            return;
        }

        let Some(callable) = self.index.graph.edge_callable(edge_id) else {
            return;
        };
        if !self.call_site_attribution_enabled(callable) {
            return;
        }

        let call_site = PendingIndirectCallSite { item, edge_id };
        if let CallableEdgeInfo::DynDispatch { method, .. } = callable {
            if let Some(trait_id) = self.index.tcx.trait_of_assoc(method) {
                self.pending_dyn_calls
                    .entry(trait_id)
                    .or_default()
                    .push(call_site);
                for cast in self.dyn_casts.get(&trait_id).cloned().unwrap_or_default() {
                    self.resolve_dyn_cast(call_site, cast);
                }
            }
            return;
        }
        self.pending_indirect_calls
            .entry(callable)
            .or_default()
            .push(call_site);
        let targets = self
            .index
            .callable_targets
            .get(&callable)
            .cloned()
            .unwrap_or_default();
        for target in targets {
            self.accept_callable_target_edge(item, edge_id, target);
        }
    }

    fn call_site_attribution_enabled(&self, callable: CallableEdgeInfo<'tcx>) -> bool {
        match callable {
            CallableEdgeInfo::FnPointer { .. } => {
                matches!(self.options.fn_pointer_edges, FnPointerEdges::CallSites)
            }
            CallableEdgeInfo::DynDispatch { .. } => matches!(
                self.options.dyn_dispatch_vtable_edges,
                DynDispatchVTableEdges::CallSites
            ),
        }
    }

    fn register_dyn_cast(&mut self, edge_id: ReachabilityEdgeId) {
        if self.options.dyn_dispatch_vtable_edges != DynDispatchVTableEdges::CallSites {
            return;
        }
        let edge = self.index.graph.edge(edge_id);
        let ReachabilityNodeKind::DynObjectCast {
            source_ty,
            target_ty,
        } = self.index.graph.node(edge.target).kind
        else {
            return;
        };
        for cast in crate::dyn_dispatch::casts(self.index.tcx, source_ty, target_ty) {
            let key = cast.trait_ref.def_id;
            if !insert_unique(self.dyn_casts.entry(key).or_default(), cast) {
                continue;
            }
            let pending = self
                .pending_dyn_calls
                .get(&key)
                .cloned()
                .unwrap_or_default();
            for site in pending {
                self.resolve_dyn_cast(site, cast);
            }
        }
    }

    fn resolve_dyn_cast(
        &mut self,
        site: PendingIndirectCallSite,
        cast: crate::dyn_dispatch::DynCast<'tcx>,
    ) {
        let Some(CallableEdgeInfo::DynDispatch { method, args }) =
            self.index.graph.edge_callable(site.edge_id)
        else {
            return;
        };
        match crate::dyn_dispatch::resolve(self.index.tcx, cast, method, args) {
            Ok(Some(target)) => self.accept_callable_target_edge(site.item, site.edge_id, target),
            Ok(None) => {}
            Err(()) => self.snapshot.mark_dyn_resolution_incomplete(site.edge_id),
        }
    }

    fn accept_callable_target_edge(
        &mut self,
        item: QueueItem,
        call_edge_id: ReachabilityEdgeId,
        target: Instance<'tcx>,
    ) {
        let call_edge = self.index.graph.edge(call_edge_id).clone();
        let callable = self
            .index
            .graph
            .edge_callable(call_edge_id)
            .expect("callable target edges require callable parent metadata");
        let target_id = self.index.graph.node_for_instance(target);
        let edge_id = self.callable_target_edge_id(call_edge_id, &call_edge, target_id, callable);
        self.accept_edge(item, edge_id);
    }

    fn callable_target_edge_id(
        &mut self,
        call_edge_id: ReachabilityEdgeId,
        call_edge: &ReachabilityEdge,
        target: ReachabilityNodeId,
        callable: CallableEdgeInfo<'tcx>,
    ) -> ReachabilityEdgeId {
        let kind = if call_edge.kind == ReachabilityEdgeKind::ModeledCall {
            ReachabilityEdgeKind::ModeledCall
        } else {
            callable_target_edge_kind(callable)
        };
        if let Some(edge_id) = self
            .index
            .graph
            .outgoing_edges(call_edge.source)
            .iter()
            .copied()
            .find(|edge_id| {
                let edge = self.index.graph.edge(*edge_id);
                self.index.graph.edge_parent(*edge_id) == Some(call_edge_id)
                    && edge.target == target
                    && edge.kind == kind
                    && self.index.graph.edge_callable(*edge_id) == Some(callable)
            })
        {
            return edge_id;
        }

        self.index.graph.push_callable_target_edge(
            ReachabilityEdge::new(
                call_edge.source,
                target,
                call_edge.origin,
                kind,
                call_edge.span,
                call_edge.mir_location,
                call_edge.callee_span,
            )
            .with_modeled_invocation(call_edge.modeled_invocation),
            Some(callable),
            call_edge_id,
        )
    }

    fn edge_matches_options(&self, edge: &ReachabilityEdge) -> bool {
        match edge.kind {
            crate::graph::ReachabilityEdgeKind::FnPointerReify
            | crate::graph::ReachabilityEdgeKind::ClosureFnPointerReify => {
                matches!(self.options.fn_pointer_edges, FnPointerEdges::ReifySites)
            }
            crate::graph::ReachabilityEdgeKind::FnPointerCallTarget => {
                matches!(self.options.fn_pointer_edges, FnPointerEdges::CallSites)
            }
            crate::graph::ReachabilityEdgeKind::VTableEntry => matches!(
                self.options.dyn_dispatch_vtable_edges,
                DynDispatchVTableEdges::CastSites
            ),
            crate::graph::ReachabilityEdgeKind::DynDispatchVTableEntry => matches!(
                self.options.dyn_dispatch_vtable_edges,
                DynDispatchVTableEdges::CallSites
            ),
            crate::graph::ReachabilityEdgeKind::DirectCall
            | crate::graph::ReachabilityEdgeKind::TailCall
            | crate::graph::ReachabilityEdgeKind::Drop
            | crate::graph::ReachabilityEdgeKind::DynObjectCast
            | crate::graph::ReachabilityEdgeKind::ConstBody
            | crate::graph::ReachabilityEdgeKind::MacroExpansion
            | crate::graph::ReachabilityEdgeKind::Assert
            | crate::graph::ReachabilityEdgeKind::IndirectCall
            | crate::graph::ReachabilityEdgeKind::ModeledCall => true,
        }
    }
}

fn callable_target_edge_kind(callable: CallableEdgeInfo<'_>) -> ReachabilityEdgeKind {
    match callable {
        CallableEdgeInfo::FnPointer { .. } => ReachabilityEdgeKind::FnPointerCallTarget,
        CallableEdgeInfo::DynDispatch { .. } => ReachabilityEdgeKind::DynDispatchVTableEntry,
    }
}

fn is_callable_target_edge(
    edge_kind: ReachabilityEdgeKind,
    callable: CallableEdgeInfo<'_>,
) -> bool {
    match callable {
        CallableEdgeInfo::FnPointer { .. } => matches!(
            edge_kind,
            ReachabilityEdgeKind::FnPointerReify | ReachabilityEdgeKind::ClosureFnPointerReify
        ),
        CallableEdgeInfo::DynDispatch { .. } => false,
    }
}

fn insert_unique<T: PartialEq>(values: &mut Vec<T>, value: T) -> bool {
    if values.contains(&value) {
        false
    } else {
        values.push(value);
        true
    }
}

#[derive(Clone, Copy)]
struct MacroExpansionFrame {
    def_id: DefId,
    call_site: Span,
}

fn macro_expansion_frames(span: Span) -> Vec<MacroExpansionFrame> {
    let mut frames = span
        .macro_backtrace()
        .filter_map(|expansion| {
            expansion.macro_def_id.map(|def_id| MacroExpansionFrame {
                def_id,
                call_site: expansion.call_site,
            })
        })
        .collect::<Vec<_>>();
    frames.reverse();
    frames.dedup_by(|left, right| {
        left.def_id == right.def_id && left.call_site.source_equal(right.call_site)
    });
    frames
}
