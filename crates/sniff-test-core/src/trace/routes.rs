//! Caller edges admitted by a forward walk from each report root.

use std::collections::VecDeque;

use crate::compiler::invocations::InvocationGraph;

use super::{FunctionId, InvocationId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeScope {
    /// Calls that execute a body.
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
}

impl<'g> RootRoutes<'g> {
    #[must_use]
    pub fn new(graph: &'g InvocationGraph, roots: &[FunctionId]) -> Self {
        let count = graph.function_count();
        let mut outgoing = vec![Vec::new(); count];
        for invocation in graph.invocations() {
            outgoing[invocation.caller().index()].push(invocation.id());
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
                }
                Reachable {
                    root,
                    body,
                    signature,
                }
            })
            .collect();
        Self { graph, reachable }
    }

    pub(crate) fn root_alias(&self, root: usize) -> FunctionId {
        self.reachable[root].root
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
    ) -> impl Iterator<Item = (InvocationId, FunctionId)> + '_ {
        self.caller_edges(function, scope)
            .filter(move |&(_, caller)| self.reachable[root].body[caller.index()])
    }

    pub fn parents(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = (InvocationId, FunctionId)> + '_ {
        self.caller_edges(function, scope)
            .filter(move |&(_, caller)| self.admits(caller, EdgeScope::Body))
    }

    fn caller_edges(
        &self,
        function: FunctionId,
        scope: EdgeScope,
    ) -> impl Iterator<Item = (InvocationId, FunctionId)> + '_ {
        let graph = self.graph;
        let incoming = match scope {
            EdgeScope::Body => graph.incoming_invocations(function),
            EdgeScope::Signature => graph.incoming_contract_visible_invocations(function),
        };
        incoming.iter().map(|&id| (id, graph.caller(id)))
    }

    #[must_use]
    pub fn admits(&self, function: FunctionId, scope: EdgeScope) -> bool {
        self.roots_for(function, scope).next().is_some()
    }
}
