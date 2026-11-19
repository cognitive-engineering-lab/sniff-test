//! Reachability analysis over Rust function instances.
//!
//! This crate builds shared graph facts for functions and compiler artifacts
//! that are reachable in MIR/HIR. It records normal calls, tail calls, drops,
//! function-pointer reification, dynamic object unsizing, vtable entries, const
//! bodies, compiler assertions, and indirect calls.
//!
//! The analysis is structural. It does not evaluate branch conditions or prove
//! that an edge is taken at runtime. A reported edge means the target is present
//! in the compiled body and should be considered possible by downstream policy
//! code.
//!
//! Create a [`ReachabilityIndex`] for a compiler context, then call
//! [`ReachabilityIndex::query`] for one root or [`ReachabilityIndex::query_many`]
//! for a shared multi-root traversal. The index stores root-independent graph
//! facts and caches expanded outgoing edges per instance. A
//! [`ReachabilitySnapshot`] records reached nodes, reached edges, depths,
//! predecessor edges, per-instance expansion outcomes, and the halt reason for
//! one query.
//!
//! Use [`ReachabilityRoot::Instance`] when the caller already has a
//! monomorphized instance, or [`ReachabilityRoot::LocalBody`] to walk a local
//! body structurally. Generic local bodies are walked with identity generic
//! arguments; unresolved trait-dispatched calls are recorded as indirect
//! boundaries instead of guessed implementations. [`ReachabilityHooks`] can
//! prevent descending into selected callees.
//! [`ReachabilityOptions::artifact_scope`] can limit body expansion to crates
//! containing query roots while retaining cross-artifact calls as explicit
//! frontier nodes. Compiler-generated drop glue is also expanded in this mode
//! so the query can reach destructors that belong to a root artifact.
//!
//! # Provenance
//!
//! This crate's reachability methodology was informed by
//! [Ferrocene](https://github.com/ferrocene/ferrocene). It is an independent
//! standalone implementation. See the repository's `ACKNOWLEDGMENTS.md` for
//! details.

#![feature(rustc_private)]
#![deny(warnings)]
#![warn(clippy::pedantic)]

extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_middle;
extern crate rustc_span;

mod analysis;
mod body;
mod dyn_dispatch;
mod graph;
mod hooks;

pub use analysis::{
    ArtifactScope, DynDispatchVTableEdges, FnPointerEdges, IntoInstance, ReachabilityIndex,
    ReachabilityOptions, ReachabilityRoot,
};
pub use graph::{
    CallableEdgeInfo, CompilerAssertLocal, CompilerAssertLocalRole, MirBodyLocation,
    ReachabilityEdge, ReachabilityEdgeId, ReachabilityEdgeKind, ReachabilityGraph,
    ReachabilityNode, ReachabilityNodeExpansion, ReachabilityNodeId, ReachabilityNodeKind,
    ReachabilitySnapshot, ReachabilityView, ReachedEdge, ReachedNode,
};
pub use hooks::{
    ModeledInvocation, ModeledInvocationKind, NoopReachabilityHooks, ReachabilityHalt,
    ReachabilityHooks,
};
