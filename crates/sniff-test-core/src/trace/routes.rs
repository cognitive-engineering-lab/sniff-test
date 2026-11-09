//! Caller transitions admitted by a contextual forward walk from report roots.
use super::{FunctionId, PropagationEdge};
use crate::compiler::invocations::InvocationGraph;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeScope {
    /// Calls that execute a body, including transparent-body ownership edges.
    Body,
    /// Body edges plus declaration surfaces that carry documented contracts.
    Signature,
}

/// An invocation occurrence and its concrete target, or a trusted report root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustedEntry {
    Invocation {
        edge: PropagationEdge,
        target: FunctionId,
    },
    Root(FunctionId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteContext {
    pub root: FunctionId,
    pub entry: Option<TrustedEntry>,
}

impl RouteContext {
    /// Trust is decided before crossing this particular entry into its caller.
    pub fn crosses_entry(self, function: FunctionId, edge: PropagationEdge, parent: Self) -> bool {
        self.entry
            == Some(TrustedEntry::Invocation {
                edge,
                target: function,
            })
            && parent.entry.is_none()
    }
}

type Parent = (PropagationEdge, FunctionId, RouteContext);

pub struct RootRoutes {
    roots: Vec<FunctionId>,
    body: BTreeMap<(FunctionId, RouteContext), Vec<Parent>>,
    signature: BTreeMap<(FunctionId, RouteContext), Vec<Parent>>,
    contexts: Vec<BTreeSet<RouteContext>>,
}

impl RootRoutes {
    #[must_use]
    pub fn new(graph: &InvocationGraph, roots: &[FunctionId]) -> Self {
        Self::with_trust(graph, roots, |_| false)
    }

    pub fn with_trust(
        graph: &InvocationGraph,
        roots: &[FunctionId],
        trusted: impl Fn(FunctionId) -> bool,
    ) -> Self {
        let count = graph.function_count();
        let mut outgoing = vec![Vec::new(); count];
        for invocation in graph.invocations() {
            outgoing[invocation.caller().index()].push(invocation.id());
        }
        let mut children = vec![Vec::new(); count];
        for index in 0..count {
            let child = FunctionId::from_index(index);
            for &edge in graph.transparent_parents(child) {
                children[graph.transparent_parent(edge).index()].push((edge, child));
            }
        }
        let mut routes = Self {
            roots: roots.to_vec(),
            body: BTreeMap::new(),
            signature: BTreeMap::new(),
            contexts: vec![BTreeSet::new(); count],
        };
        let mut queue = VecDeque::new();
        for &root in roots {
            let context = RouteContext {
                root,
                entry: trusted(root).then_some(TrustedEntry::Root(root)),
            };
            routes.contexts[root.index()].insert(context);
            queue.push_back((root, context));
        }
        let mut visited = BTreeSet::new();
        while let Some((function, context)) = queue.pop_front() {
            if !visited.insert((function, context)) {
                continue;
            }
            for &id in &outgoing[function.index()] {
                let edge = PropagationEdge::Invocation(id);
                let invocation = graph.invocation(id);
                for (target, body) in invocation
                    .function_targets()
                    .map(|f| (f, true))
                    .chain(invocation.declaration_targets().map(|f| (f, false)))
                {
                    let next = routes.record(function, context, edge, target, body, &trusted);
                    if body {
                        queue.push_back((target, next));
                    }
                }
            }
            for &(edge, child) in &children[function.index()] {
                let next = routes.record(
                    function,
                    context,
                    PropagationEdge::TransparentBody(edge),
                    child,
                    true,
                    &trusted,
                );
                queue.push_back((child, next));
            }
        }
        for parents in routes
            .body
            .values_mut()
            .chain(routes.signature.values_mut())
        {
            parents.sort();
            parents.dedup();
        }
        routes
    }

    fn record(
        &mut self,
        parent: FunctionId,
        context: RouteContext,
        edge: PropagationEdge,
        target: FunctionId,
        body: bool,
        trusted: &impl Fn(FunctionId) -> bool,
    ) -> RouteContext {
        let next = RouteContext {
            root: context.root,
            entry: context
                .entry
                .or_else(|| trusted(target).then_some(TrustedEntry::Invocation { edge, target })),
        };
        self.contexts[target.index()].insert(next);
        let transition = (edge, parent, context);
        self.signature
            .entry((target, next))
            .or_default()
            .push(transition);
        if body {
            self.body
                .entry((target, next))
                .or_default()
                .push(transition);
        }
        next
    }

    pub fn roots(&self) -> &[FunctionId] {
        &self.roots
    }

    pub fn contexts(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = RouteContext> + '_ {
        self.contexts[function.index()]
            .iter()
            .copied()
            .filter(move |&context| {
                self.is_root(function, context)
                    || self.parents_in(function, scope, context).next().is_some()
            })
    }

    pub fn is_root(&self, function: FunctionId, context: RouteContext) -> bool {
        context.root == function
            && (context.entry.is_none() || context.entry == Some(TrustedEntry::Root(function)))
    }

    pub fn parents_in(
        &self,
        function: FunctionId,
        scope: EdgeScope,
        context: RouteContext,
    ) -> impl Iterator<Item = Parent> + '_ {
        let table = match scope {
            EdgeScope::Body => &self.body,
            EdgeScope::Signature => &self.signature,
        };
        table
            .get(&(function, context))
            .into_iter()
            .flatten()
            .copied()
    }

    pub fn parents(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = (PropagationEdge, FunctionId)> + '_ {
        self.contexts(function, scope).flat_map(move |context| {
            self.parents_in(function, scope, context)
                .map(|(edge, parent, _)| (edge, parent))
        })
    }

    #[must_use]
    pub fn admits(&self, function: FunctionId, scope: EdgeScope) -> bool {
        self.contexts(function, scope).next().is_some()
    }
}
