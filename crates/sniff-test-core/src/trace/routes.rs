//! Caller edges admitted by a forward walk from each report root.

use std::collections::VecDeque;

use rustc_data_structures::graph::{scc::Sccs, vec_graph::VecGraph};

use crate::compiler::invocations::InvocationGraph;

use super::{FunctionId, PropagationEdge};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeScope {
    /// Calls that execute a body, including transparent-body ownership edges.
    Body,
    /// Body edges plus declaration surfaces that carry documented contracts.
    Signature,
}

struct Reachable {
    root: FunctionId,
    body: Vec<bool>,
    signature: Vec<bool>,
}

/// Reachability for each report-root alias, with caller edges shared by all roots.
pub struct RootRoutes<'g> {
    graph: &'g InvocationGraph,
    reachable: Vec<Reachable>,
    components: Vec<usize>,
}

impl<'g> RootRoutes<'g> {
    #[must_use]
    pub fn new(graph: &'g InvocationGraph, roots: &[FunctionId]) -> Self {
        let count = graph.function_count();
        let mut edges = Vec::new();
        let mut outgoing = vec![Vec::new(); count];
        for invocation in graph.invocations() {
            // Signature routes include execution targets and declarations.
            for target in invocation
                .function_targets()
                .chain(invocation.declaration_targets())
            {
                edges.push((invocation.caller().index(), target.index()));
            }
            outgoing[invocation.caller().index()].push(invocation.id());
        }
        let mut children = vec![Vec::new(); count];
        for index in 0..count {
            let child = FunctionId::from_index(index);
            for &edge in graph.transparent_parents(child) {
                let parent = graph.transparent_parent(edge).index();
                edges.push((parent, index));
                children[parent].push(child);
            }
        }

        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let reachable = roots
            .into_iter()
            .map(|root| {
                let mut body = vec![false; count];
                let mut signature = vec![false; count];
                let mut pending = VecDeque::from([root]);
                body[root.index()] = true;
                while let Some(function) = pending.pop_front() {
                    signature[function.index()] = true;
                    for &id in &outgoing[function.index()] {
                        let invocation = graph.invocation(id);
                        for declaration in invocation.declaration_targets() {
                            signature[declaration.index()] = true;
                        }
                        for target in invocation.function_targets() {
                            if !std::mem::replace(&mut body[target.index()], true) {
                                pending.push_back(target);
                            }
                        }
                    }
                    for &child in &children[function.index()] {
                        if !std::mem::replace(&mut body[child.index()], true) {
                            pending.push_back(child);
                        }
                    }
                }
                Reachable {
                    root,
                    body,
                    signature,
                }
            })
            .collect();
        let sccs = Sccs::<usize, usize>::new(&VecGraph::<usize>::new(count, edges));
        let components = (0..count).map(|node| sccs.scc(node)).collect();
        Self {
            graph,
            reachable,
            components,
        }
    }

    pub(super) fn component(&self, function: FunctionId) -> usize {
        self.components[function.index()]
    }

    pub(crate) fn roots_for(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = usize> + '_ {
        self.reachable
            .iter()
            .enumerate()
            .filter_map(move |(index, reachable)| {
                let functions = match scope {
                    EdgeScope::Body => &reachable.body,
                    EdgeScope::Signature => &reachable.signature,
                };
                functions[function.index()].then_some(index)
            })
    }

    pub(crate) fn is_root(&self, function: FunctionId, root: usize) -> bool {
        self.reachable[root].root == function
    }

    pub(crate) fn parents_for(
        &self,
        function: FunctionId,
        scope: EdgeScope,
        root: usize,
    ) -> impl Iterator<Item = (PropagationEdge, FunctionId)> + '_ {
        self.caller_edges(function, scope)
            .filter(move |&(_, caller)| self.reachable[root].body[caller.index()])
    }

    pub fn parents(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = (PropagationEdge, FunctionId)> + '_ {
        self.caller_edges(function, scope)
            .filter(move |&(_, caller)| self.admits(caller, EdgeScope::Body))
    }

    fn caller_edges(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = (PropagationEdge, FunctionId)> + '_ {
        let graph = self.graph;
        let incoming = match scope {
            EdgeScope::Body => graph.incoming_invocations(function),
            EdgeScope::Signature => graph.incoming_contract_visible_invocations(function),
        };
        incoming
            .iter()
            .map(|&invocation| {
                (
                    PropagationEdge::Invocation(invocation),
                    graph.caller(invocation),
                )
            })
            .chain(graph.transparent_parents(function).iter().map(|&edge| {
                (
                    PropagationEdge::TransparentBody(edge),
                    graph.transparent_parent(edge),
                )
            }))
    }

    #[must_use]
    pub fn admits(&self, function: FunctionId, scope: EdgeScope) -> bool {
        self.roots_for(function, scope).next().is_some()
    }
}
