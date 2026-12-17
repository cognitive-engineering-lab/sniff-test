//! What an analysis keeps of one effect's trace so `--explain` can list every
//! execution path of a traced finding later without tracing again.
//!
//! Graph and trace IDs are numbered per run, so a record keeps call steps
//! already rendered and numbers its nodes itself.

use std::collections::BTreeMap;
use std::sync::Arc;

use rustc_data_structures::fx::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::artifact::ArtifactFacts;
use crate::compiler::invocations::InvocationGraph;
use crate::effects::EffectMetadata;
use crate::effects::concrete::ConcreteEffect;
use crate::effects::obligation::{TrackedEffect, TrackedOrigin};
use crate::report_model::{
    EffectCompleteness, InterpretationRoot, InterpretedFinding, InterpretedPath, InterpretedSite,
    RootInterpretation, TraceId,
};
use crate::trace::{EffectTrace, PropagatedSite, TraceNodeId};

use super::{SiteRenderer, concrete_origin_sites};

/// Every traced finding of one effect with the trace nodes behind it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainRecord {
    sites: Vec<RecordedSite>,
    nodes: Vec<RecordedNode>,
    traces: BTreeMap<TraceId, RecordedTrace>,
}

/// A call or operation, preceded by the macro invocation that presents it
/// when that is a different site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordedSite {
    sink: Option<Arc<InterpretedSite>>,
    source: Arc<InterpretedSite>,
}

/// A trace node: its function, compared only for equality, its first arrival,
/// and the arrivals merged into it. A node without a first arrival seeds its
/// origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordedNode(u32, Option<Arrival>, Vec<Arrival>);

/// The node an arrival comes from, one hop closer to the origin, and the
/// rendered call it crosses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Arrival(u32, Option<u32>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordedTrace {
    root: InterpretationRoot,
    finding: InterpretedFinding,
    ends: Vec<RecordedEnd>,
}

/// A root arrival with the finding's trace ID, and the site its paths end at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct RecordedEnd(u32, Option<u32>);

impl ExplainRecord {
    /// Function declarations used to label roots and describe callee contracts.
    pub fn declarations(&self) -> impl Iterator<Item = crate::artifact::FunctionId> + '_ {
        self.traces.values().flat_map(|trace| {
            std::iter::once(trace.root.function).chain(
                trace
                    .finding
                    .callee
                    .as_ref()
                    .and_then(|callee| callee.function),
            )
        })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.traces.is_empty()
    }

    /// The finding with trace ID `id` and every execution path behind it,
    /// bound to `effect`.
    #[must_use]
    pub fn explain(&self, id: TraceId, effect: &EffectMetadata) -> Option<RootInterpretation> {
        let trace = self.traces.get(&id)?;
        let mut finding = trace.finding.clone();
        if finding.effect.key != effect.key {
            return None;
        }
        finding.effect = effect.clone();
        finding.paths = trace
            .ends
            .iter()
            .flat_map(|end| {
                self.simple_paths(end.0).into_iter().map(|hops| {
                    let mut steps = Vec::new();
                    for site in hops.into_iter().chain([end.1]).flatten() {
                        let site = &self.sites[site as usize];
                        steps.extend(site.sink.iter().cloned());
                        steps.push(Arc::clone(&site.source));
                    }
                    InterpretedPath { steps }
                })
            })
            .collect();
        Some(RootInterpretation {
            root: trace.root.clone(),
            findings: vec![finding],
            completeness: EffectCompleteness {
                effects: BTreeMap::new(),
            },
        })
    }

    /// Every simple path to `node`, each a list of rendered calls from `node`
    /// back toward its origin, shortest first. A path never revisits a
    /// function. `node`'s merged arrivals are not followed, since each root
    /// arrival is a distinct finding.
    fn simple_paths(&self, node: u32) -> Vec<Vec<Option<u32>>> {
        let RecordedNode(function, Some(first), _) = self.nodes[node as usize] else {
            return vec![Vec::new()];
        };
        let mut paths = Vec::new();
        let mut on_path = FxHashSet::from_iter([function]);
        let mut hops = Vec::new();
        // Each frame is a node on the path and the index of its next arrival.
        let mut frames = Vec::new();
        self.enter(first, &mut on_path, &mut hops, &mut frames, &mut paths);
        while let Some((current, next)) = frames.last_mut() {
            let current = *current;
            let arrival = self.arrivals(current).nth(*next);
            *next += 1;
            if let Some(arrival) = arrival {
                self.enter(arrival, &mut on_path, &mut hops, &mut frames, &mut paths);
            } else {
                frames.pop();
                hops.pop();
                on_path.remove(&self.nodes[current as usize].0);
            }
        }
        paths.sort_by_key(Vec::len);
        paths
    }

    /// The first arrival at `node`, then the merged ones.
    fn arrivals(&self, node: u32) -> impl Iterator<Item = Arrival> + '_ {
        let RecordedNode(_, first, merged) = &self.nodes[node as usize];
        first.iter().chain(merged).copied()
    }

    fn enter(
        &self,
        arrival: Arrival,
        on_path: &mut FxHashSet<u32>,
        hops: &mut Vec<Option<u32>>,
        frames: &mut Vec<(u32, usize)>,
        paths: &mut Vec<Vec<Option<u32>>>,
    ) {
        let Arrival(node, site) = arrival;
        let RecordedNode(function, first, _) = &self.nodes[node as usize];
        if !on_path.insert(*function) {
            return;
        }
        hops.push(site);
        // A path ends at the seed that starts its origin.
        if first.is_none() {
            paths.push(hops.clone());
            hops.pop();
            on_path.remove(function);
        } else {
            frames.push((node, 0));
        }
    }
}

/// Builds one effect's record from its trace, keeping only nodes on a path
/// to a traced finding and rendering each call once.
pub(super) struct ExplainRecordBuilder<'t> {
    trace: &'t EffectTrace,
    record: ExplainRecord,
    nodes: FxHashMap<TraceNodeId, u32>,
    hops: FxHashMap<PropagatedSite, Option<u32>>,
}

/// What rendering a recorded site needs.
pub(super) struct RenderContext<'r, 'a, 'b, 'c, 'd> {
    pub(super) artifact: &'r ArtifactFacts,
    pub(super) graph: &'r InvocationGraph,
    pub(super) tracked: &'r TrackedEffect<'a, 'b, ConcreteEffect<'c>>,
    pub(super) renderer: &'d mut SiteRenderer,
}

impl<'t> ExplainRecordBuilder<'t> {
    pub(super) fn new(trace: &'t EffectTrace) -> Self {
        Self {
            trace,
            record: ExplainRecord::default(),
            nodes: FxHashMap::default(),
            hops: FxHashMap::default(),
        }
    }

    pub(super) fn finish(self) -> ExplainRecord {
        self.record
    }

    /// Keep `finding` with its root arrivals `ends`. The first finding with a
    /// trace ID is the one explained.
    pub(super) fn add(
        &mut self,
        root: &InterpretationRoot,
        finding: &InterpretedFinding,
        ends: &[TraceNodeId],
        context: &mut RenderContext<'_, '_, '_, '_, '_>,
    ) {
        let Some(id) = finding.trace_id else {
            return;
        };
        if self.record.traces.contains_key(&id) {
            return;
        }
        let ends = ends
            .iter()
            .filter_map(|&end| {
                let endpoint = self.trace.node(end)?;
                let origin = *endpoint.origin();
                let source = endpoint.sites.source;
                let node = self.node(end, context);
                // Supplier attribution is for the diagnostic. The execution
                // path ends at the consumer's actual invocation of the callback.
                let last = match source {
                    Some(site)
                        if matches!(origin, TrackedOrigin::DocumentedInvocation { .. })
                            && context
                                .graph
                                .invocation(site.edge)
                                .invokes_callable_parameter() =>
                    {
                        self.hop(site, context)
                    }
                    _ => self.origin(origin, finding, context),
                };
                Some(RecordedEnd(node, last))
            })
            .collect();
        let mut finding = finding.clone();
        finding.paths.clear();
        self.record.traces.insert(
            id,
            RecordedTrace {
                root: root.clone(),
                finding,
                ends,
            },
        );
    }

    /// The site every path of `origin` ends at: its own sink and source, or
    /// the finding's source for a documented invocation.
    fn origin(
        &mut self,
        origin: TrackedOrigin,
        finding: &InterpretedFinding,
        context: &RenderContext<'_, '_, '_, '_, '_>,
    ) -> Option<u32> {
        let site =
            match concrete_origin_sites(context.artifact, context.graph, context.tracked, origin) {
                Some(sites) => RecordedSite::new(&sites.sink?, &sites.source?),
                None => RecordedSite {
                    sink: None,
                    source: Arc::clone(finding.sites.source.as_ref()?),
                },
            };
        Some(self.push_site(site))
    }

    /// Number `id` and every node it is reached from.
    fn node(&mut self, id: TraceNodeId, context: &mut RenderContext<'_, '_, '_, '_, '_>) -> u32 {
        let trace = self.trace;
        let mut pending = Vec::new();
        let index = self.number(id, &mut pending);
        while let Some(id) = pending.pop() {
            let node = trace.node(id).expect("trace arrivals name trace nodes");
            let mut arrivals = trace
                .arrivals(id)
                .map(|arrival| {
                    let from = self.number(arrival.node, &mut pending);
                    let target = trace
                        .node(arrival.node)
                        .expect("trace arrivals name trace nodes")
                        .function();
                    let site = self.hop(
                        PropagatedSite {
                            edge: arrival.edge,
                            target,
                        },
                        context,
                    );
                    Arrival(from, site)
                })
                .collect::<Vec<_>>();
            let first = node.parent.is_some().then(|| arrivals.remove(0));
            let function = u32::try_from(node.function().index()).expect("function index fits");
            self.record.nodes[self.nodes[&id] as usize] = RecordedNode(function, first, arrivals);
        }
        index
    }

    /// The record's number for `id`, queueing a node seen for the first time.
    fn number(&mut self, id: TraceNodeId, pending: &mut Vec<TraceNodeId>) -> u32 {
        if let Some(&index) = self.nodes.get(&id) {
            return index;
        }
        let index = u32::try_from(self.record.nodes.len()).expect("node count fits");
        self.record.nodes.push(RecordedNode(0, None, Vec::new()));
        self.nodes.insert(id, index);
        pending.push(id);
        index
    }

    fn hop(
        &mut self,
        site: PropagatedSite,
        context: &mut RenderContext<'_, '_, '_, '_, '_>,
    ) -> Option<u32> {
        if let Some(&index) = self.hops.get(&site) {
            return index;
        }
        let index = context
            .renderer
            .render(context.artifact, context.graph, site)
            .map(|site| RecordedSite::new(&site.sink, &site.source))
            .map(|site| self.push_site(site));
        self.hops.insert(site, index);
        index
    }

    fn push_site(&mut self, site: RecordedSite) -> u32 {
        let index = u32::try_from(self.record.sites.len()).expect("site count fits");
        self.record.sites.push(site);
        index
    }
}

impl RecordedSite {
    fn new(sink: &Arc<InterpretedSite>, source: &Arc<InterpretedSite>) -> Self {
        Self {
            sink: (!Arc::ptr_eq(sink, source)).then(|| Arc::clone(sink)),
            source: Arc::clone(source),
        }
    }
}
