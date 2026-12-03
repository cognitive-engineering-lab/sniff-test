//! Caller edges admitted by a forward walk from each report root.

use std::collections::VecDeque;

use crate::compiler::invocations::InvocationGraph;

use super::{ContainmentCheck, FunctionId, InvocationId, PropagationEdge, PropagationSites};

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
    anchors: Vec<bool>,
}

/// Reachability for each report-root alias, with caller edges shared by all roots.
pub struct RootRoutes<'g> {
    graph: &'g InvocationGraph,
    reachable: Vec<Reachable>,
    outgoing: Vec<Vec<InvocationId>>,
    children: Vec<Vec<FunctionId>>,
}

impl<'g> RootRoutes<'g> {
    #[must_use]
    pub fn new(graph: &'g InvocationGraph, roots: &[FunctionId]) -> Self {
        let count = graph.function_count();
        let mut outgoing = vec![Vec::new(); count];
        for invocation in graph.invocations() {
            outgoing[invocation.caller().index()].push(invocation.id());
        }
        let mut children = vec![Vec::new(); count];
        for index in 0..count {
            let child = FunctionId::from_index(index);
            for &edge in graph.transparent_parents(child) {
                let parent = graph.transparent_parent(edge).index();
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
                let anchors = surviving_sites(
                    root,
                    graph,
                    &body,
                    &outgoing,
                    &children,
                    |_, _| false,
                    SiteRole::Anchor,
                );
                Reachable {
                    root,
                    body,
                    signature,
                    anchors,
                }
            })
            .collect();
        Self {
            graph,
            reachable,
            outgoing,
            children,
        }
    }

    pub(crate) fn site_routes(
        &self,
        can_contain: Option<&ContainmentCheck<'_>>,
    ) -> SiteRoutes<'_, 'g> {
        let containment = can_contain.map(|can_contain| {
            self.reachable
                .iter()
                .map(|route| {
                    surviving_sites(
                        route.root,
                        self.graph,
                        &route.body,
                        &self.outgoing,
                        &self.children,
                        can_contain,
                        SiteRole::Containment,
                    )
                })
                .collect()
        });
        SiteRoutes {
            routes: self,
            containment,
        }
    }

    pub(crate) fn root_index(&self, root: FunctionId) -> Option<usize> {
        self.reachable
            .binary_search_by_key(&root, |route| route.root)
            .ok()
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

pub(crate) struct SiteRoutes<'r, 'g> {
    routes: &'r RootRoutes<'g>,
    containment: Option<Vec<Vec<bool>>>,
}

impl SiteRoutes<'_, '_> {
    pub fn root_index(&self, root: FunctionId) -> Option<usize> {
        self.routes.root_index(root)
    }

    /// Drop sites which every continuation to this root will replace. The
    /// caller graph here is a superset of the domain's policy-admitted edges.
    pub fn retain(&self, root: usize, function: FunctionId, sites: &mut PropagationSites) {
        if !self.routes.reachable[root].anchors[function.index()] {
            sites.anchor = None;
        }
        if self
            .containment
            .as_ref()
            .is_none_or(|routes| !routes[root][function.index()])
        {
            sites.containment = None;
        }
    }
}

#[derive(Clone, Copy)]
enum SiteRole {
    Anchor,
    Containment,
}

/// Walk outward along edges that leave the corresponding incoming site
/// untouched during propagation. A declaration can be reached directly but
/// does not make its body reachable.
fn surviving_sites(
    root: FunctionId,
    graph: &InvocationGraph,
    bodies: &[bool],
    outgoing: &[Vec<InvocationId>],
    children: &[Vec<FunctionId>],
    can_contain: impl Fn(crate::artifact::FunctionId, crate::artifact::CallId) -> bool,
    role: SiteRole,
) -> Vec<bool> {
    let mut reachable = vec![false; graph.function_count()];
    reachable[root.index()] = true;
    let mut pending = VecDeque::from([root]);
    while let Some(caller) = pending.pop_front() {
        if !bodies[caller.index()] {
            continue;
        }
        let mut admit = |target: FunctionId| {
            if !std::mem::replace(&mut reachable[target.index()], true) {
                pending.push_back(target);
            }
        };
        for &id in &outgoing[caller.index()] {
            let invocation = graph.invocation(id);
            for target in invocation
                .function_targets()
                .chain(invocation.declaration_targets())
            {
                let replaces = graph
                    .source_edge(id, target)
                    .is_some_and(|call| match role {
                        SiteRole::Anchor => true,
                        SiteRole::Containment => {
                            can_contain(graph.stable_function(caller), call.id)
                        }
                    });
                if !replaces {
                    admit(target);
                }
            }
        }
        if matches!(role, SiteRole::Containment) {
            for &child in &children[caller.index()] {
                admit(child);
            }
        }
    }
    reachable
}
