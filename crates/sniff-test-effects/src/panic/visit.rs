//! Converts rustc MIR assertions into stable artifact classifications.

use rustc_hir::def_id::DefId;
use rustc_middle::mir::{AssertKind, Location, TerminatorKind};
use rustc_middle::ty::Ty;
use rustc_span::{ExpnKind, Span};
use sniff_test_core::effects::visit::{MirEffectCx, MirEffectPass, MirEffectSeed, MirEffectSource};
use sniff_test_core::namespace::canonical_namespace;

use super::PanicOperation;

pub struct CompilerAssertPass;

/// Turns calls into rustc's built-in panic runtime into invocation sources.
///
/// Panic source recognition belongs to the panic effect writer. Persisting it
/// during extraction lets shared concrete probing consume the same invocation
/// facts as every other effect instead of knowing about panic sink policy.
pub struct BuiltinPanicInvocationPass;

impl MirEffectPass for BuiltinPanicInvocationPass {
    fn check_call<'tcx>(
        &mut self,
        cx: MirEffectCx<'tcx>,
        callee: Option<DefId>,
        _callable_ty: Ty<'tcx>,
        location: Location,
    ) -> Option<MirEffectSeed> {
        if !callee.is_some_and(|callee| is_builtin_panic_sink(cx, callee)) {
            return None;
        }
        let span = cx.body().source_info(location).span;
        if let Some((operation, origin)) = panic_macro_origin(cx, span) {
            // The std macro is the source; its expansion is not user code.
            return Some(MirEffectSeed {
                location,
                kind: operation.into(),
                source: MirEffectSource::Operation,
                suppress_in_compiler_context: false,
                origin_span: Some(origin),
            });
        }
        Some(MirEffectSeed {
            location,
            // Preserve the existing report kind for panic invocations.
            kind: PanicOperation::ConfiguredInvocation.into(),
            source: MirEffectSource::Invocation {
                requires_documented_obligation: false,
            },
            suppress_in_compiler_context: false,
            origin_span: None,
        })
    }
}

/// The outermost std panic macro around a panic-runtime call, and the span of
/// its invocation. Only the std macros directly enclosing the call count: the
/// first user-defined macro ends the search.
fn panic_macro_origin(cx: MirEffectCx<'_>, span: Span) -> Option<(PanicOperation, Span)> {
    let mut origin = None;
    for expansion in span.macro_backtrace() {
        if !matches!(expansion.kind, ExpnKind::Macro(..)) {
            continue;
        }
        let Some(def_id) = expansion.macro_def_id else {
            break;
        };
        let path = canonical_namespace(cx.tcx(), def_id);
        if !is_std_path(&path) {
            break;
        }
        if let Some(operation) = panic_macro_operation(&path) {
            origin = Some((operation, expansion.call_site));
        }
    }
    // Before edition 2021, `assert!(cond, msg)` emits its `panic!` in the
    // caller's context, leaving no `assert` frame. The invocation text still
    // names the macro the user wrote.
    origin.map(|(operation, call_site)| {
        let written = cx
            .tcx()
            .sess
            .source_map()
            .span_to_snippet(call_site)
            .ok()
            .and_then(|snippet| written_macro_operation(&snippet));
        (written.unwrap_or(operation), call_site)
    })
}

/// The panic operation of the macro invoked by `snippet`, such as
/// `assert!(cond, "msg")`.
fn written_macro_operation(snippet: &str) -> Option<PanicOperation> {
    let (path, _) = snippet.split_once('!')?;
    let path = path.trim();
    path.chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
        .then(|| panic_macro_operation(path))
        .flatten()
}

fn is_std_path(path: &str) -> bool {
    matches!(path.split("::").next(), Some("core" | "std" | "alloc"))
}

/// Std panic macros reported as panic sources, keyed by their last path
/// segment.
fn panic_macro_operation(path: &str) -> Option<PanicOperation> {
    Some(match path.rsplit("::").next()? {
        "assert" | "assert_eq" | "assert_ne" | "debug_assert" | "debug_assert_eq"
        | "debug_assert_ne" => PanicOperation::Assertion,
        "panic" => PanicOperation::ExplicitPanic,
        "unreachable" => PanicOperation::Unreachable,
        "todo" => PanicOperation::Todo,
        "unimplemented" => PanicOperation::Unimplemented,
        _ => return None,
    })
}

fn is_builtin_panic_sink(cx: MirEffectCx<'_>, callee: DefId) -> bool {
    let path = canonical_namespace(cx.tcx(), callee);
    is_builtin_panic_sink_path(&path)
}

fn is_builtin_panic_sink_path(path: &str) -> bool {
    path.starts_with("core::panicking::")
        || path.starts_with("std::panicking::")
        || matches!(
            path,
            "core::std::rt::panic_fmt"
                | "std::rt::panic_fmt"
                | "core::option::unwrap_failed"
                | "core::result::unwrap_failed"
                | "std::option::unwrap_failed"
                | "std::result::unwrap_failed"
        )
}

impl MirEffectPass for CompilerAssertPass {
    fn check_body(&mut self, cx: MirEffectCx<'_>) -> Vec<MirEffectSeed> {
        cx.body()
            .basic_blocks
            .iter_enumerated()
            .filter_map(|(block, data)| {
                let terminator = data.terminator();
                let TerminatorKind::Assert { msg, .. } = &terminator.kind else {
                    return None;
                };
                Some(MirEffectSeed {
                    location: Location {
                        block,
                        statement_index: data.statements.len(),
                    },
                    kind: compiler_assert_kind(msg.as_ref())?.into(),
                    source: MirEffectSource::Operation,
                    suppress_in_compiler_context: false,
                    origin_span: None,
                })
            })
            .collect()
    }
}

fn compiler_assert_kind<O>(kind: &AssertKind<O>) -> Option<PanicOperation> {
    Some(match kind {
        AssertKind::BoundsCheck { .. } => PanicOperation::BoundsCheck,
        AssertKind::Overflow(..) => PanicOperation::Overflow,
        AssertKind::OverflowNeg(..) => PanicOperation::OverflowNegation,
        AssertKind::DivisionByZero(..) => PanicOperation::DivisionByZero,
        AssertKind::RemainderByZero(..) => PanicOperation::RemainderByZero,
        AssertKind::ResumedAfterReturn(..)
        | AssertKind::ResumedAfterPanic(..)
        | AssertKind::ResumedAfterDrop(..) => return None,
        AssertKind::MisalignedPointerDereference { .. } => {
            PanicOperation::MisalignedPointerDereference
        }
        AssertKind::NullPointerDereference => PanicOperation::NullPointerDereference,
        AssertKind::InvalidEnumConstruction(..) => PanicOperation::InvalidEnumConstruction,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        PanicOperation, is_builtin_panic_sink_path, panic_macro_operation, written_macro_operation,
    };

    #[test]
    fn classifies_std_panic_macros_by_name() {
        for (path, operation) in [
            ("core::macros::assert", PanicOperation::Assertion),
            ("core::macros::assert_eq", PanicOperation::Assertion),
            ("core::macros::debug_assert_ne", PanicOperation::Assertion),
            ("std::macros::panic", PanicOperation::ExplicitPanic),
            ("core::macros::unreachable", PanicOperation::Unreachable),
            ("core::macros::todo", PanicOperation::Todo),
            ("core::macros::unimplemented", PanicOperation::Unimplemented),
        ] {
            assert_eq!(panic_macro_operation(path), Some(operation), "{path}");
        }
        assert_eq!(panic_macro_operation("core::panic::panic_2021"), None);
        assert_eq!(panic_macro_operation("core::macros::format_args"), None);
    }

    #[test]
    fn classifies_the_macro_written_at_an_invocation() {
        assert_eq!(
            written_macro_operation("assert!(v != 0, \"nonzero\")"),
            Some(PanicOperation::Assertion)
        );
        assert_eq!(
            written_macro_operation("std::debug_assert!(ok)"),
            Some(PanicOperation::Assertion)
        );
        assert_eq!(
            written_macro_operation("panic!(\"a!b\")"),
            Some(PanicOperation::ExplicitPanic)
        );
        assert_eq!(written_macro_operation("check(x)"), None);
        assert_eq!(written_macro_operation("x != y!"), None);
    }

    #[test]
    fn recognizes_every_former_builtin_panic_sink() {
        for path in [
            "core::panicking::panic_fmt",
            "std::panicking::panic_fmt",
            "core::std::rt::panic_fmt",
            "std::rt::panic_fmt",
            "core::option::unwrap_failed",
            "core::result::unwrap_failed",
            "std::option::unwrap_failed",
            "std::result::unwrap_failed",
        ] {
            assert!(is_builtin_panic_sink_path(path), "{path}");
        }
        assert!(!is_builtin_panic_sink_path(
            "ambiguous_markers::configured_sink"
        ));
        assert!(!is_builtin_panic_sink_path("core::option::unwrap"));
    }
}
