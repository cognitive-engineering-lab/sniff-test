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

/// Union of the bodies and contract surfaces reachable from the selected roots.
pub struct RootRoutes<'g> {
    graph: &'g InvocationGraph,
    roots: Vec<bool>,
    body: Vec<bool>,
    signature: Vec<bool>,
}

impl<'g> RootRoutes<'g> {
    #[must_use]
    pub fn new(graph: &'g InvocationGraph, roots: &[FunctionId]) -> Self {
        let count = graph.function_count();
        let mut outgoing = vec![Vec::new(); count];
        for invocation in graph.invocations() {
            outgoing[invocation.caller().index()].push(invocation.id());
        }
        let mut body = vec![false; count];
        let mut selected = vec![false; count];
        let mut signature = vec![false; count];
        let mut pending = VecDeque::new();
        for &root in roots {
            selected[root.index()] = true;
            if !std::mem::replace(&mut body[root.index()], true) {
                pending.push_back(root);
            }
        }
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
        Self {
            graph,
            roots: selected,
            body,
            signature,
        }
    }

    pub(crate) fn is_root(&self, function: FunctionId) -> bool {
        self.roots[function.index()]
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
        match scope {
            EdgeScope::Body => self.body[function.index()],
            EdgeScope::Signature => self.signature[function.index()],
        }
    }
}
